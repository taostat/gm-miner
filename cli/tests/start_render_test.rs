#![expect(
    clippy::expect_used,
    reason = "integration tests intentionally fail hard on unexpected command output"
)]

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    process::Command,
};

#[path = "common/ingress.rs"]
mod ingress;

use ingress::ingress;
use mlua::Lua;
use serde_json::{json, Value};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cli crate must live under repo root")
        .to_owned()
}

fn render_envoy<I, K, V>(vars: I) -> (std::process::ExitStatus, String, String, String)
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    render_envoy_with_args(&[], vars)
}

/// Run start.sh render-only with `args`; `--env-checked` skips the
/// `gmcli start-env` gate to reach the script's own checks behind it.
fn render_envoy_with_args<I, K, V>(
    args: &[&str],
    vars: I,
) -> (std::process::ExitStatus, String, String, String)
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    let root = repo_root();
    let out = tempfile::NamedTempFile::new().expect("temp rendered config");
    let output = Command::new("bash")
        .arg(root.join("image/start.sh"))
        .args(args)
        .env_clear()
        .env("PATH", "/bin:/usr/bin:/usr/local/bin")
        .env("GM_START_RENDER_ONLY", "1")
        .env("GMCLI_BIN", env!("CARGO_BIN_EXE_gmcli"))
        .env("GM_ENVOY_TEMPLATE_DIR", root.join("image/envoy"))
        .env("GM_RENDERED_CONFIG", out.path())
        .env("GM_NETWORK", "testnet")
        .env("GM_NODE_SECRET", "test-node-secret-0001")
        .envs(vars)
        .output()
        .expect("run start.sh render-only");
    let rendered = std::fs::read_to_string(out.path()).unwrap_or_default();
    (
        output.status,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        rendered,
    )
}

fn config(rendered: &str) -> Value {
    serde_json::from_str(rendered).expect("rendered Envoy config must be valid JSON")
}

fn data_plane_lua(rendered: &str) -> String {
    ingress(&config(rendered))["http_filters"]
        .as_array()
        .expect("filters")
        .iter()
        .find(|filter| filter["name"] == "envoy.filters.http.lua")
        .expect("Lua filter")["typed_config"]["default_source_code"]["inline_string"]
        .as_str()
        .expect("Lua source")
        .to_owned()
}

fn route<'a>(config: &'a Value, provider: &str, path: &str) -> &'a Value {
    let bare = path.split('?').next().expect("path");
    ingress(config)["route_config"]["virtual_hosts"][0]["routes"]
        .as_array()
        .expect("routes")
        .iter()
        .find(|route| {
            let target = &route["match"];
            let path_matches = target["path"].as_str() == Some(bare)
                || target["prefix"]
                    .as_str()
                    .is_some_and(|prefix| bare.starts_with(prefix))
                || target["safe_regex"]["regex"]
                    .as_str()
                    .is_some_and(|pattern| {
                        regex::Regex::new(pattern)
                            .expect("route regex")
                            .is_match(bare)
                    });
            path_matches
                && target["headers"].as_array().is_none_or(|headers| {
                    headers.iter().any(|header| {
                        header["name"] == "x-gm-provider"
                            && header["string_match"]["exact"] == provider
                    })
                })
        })
        .expect("matching route")
}

fn cluster<'a>(config: &'a Value, name: &str) -> &'a Value {
    config["static_resources"]["clusters"]
        .as_array()
        .expect("clusters")
        .iter()
        .find(|cluster| cluster["name"] == name)
        .expect("cluster")
}

fn assert_tls(config: &Value, name: &str, host: &str) {
    let upstream = cluster(config, name);
    let tls = &upstream["transport_socket"]["typed_config"];
    assert_eq!(tls["sni"], host);
    let expected_matcher = if host.ends_with(".azure.com") {
        json!({"suffix": format!(".{}", host.split_once('.').expect("Azure resource host").1)})
    } else {
        json!({"exact": host})
    };
    assert_eq!(
        tls["common_tls_context"]["validation_context"]["match_typed_subject_alt_names"][0]
            ["matcher"],
        expected_matcher
    );
    assert_eq!(
        upstream["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
            ["socket_address"]["address"],
        host
    );
}

fn execute_lua(source: &str) {
    Lua::new()
        .load(source)
        .exec()
        .expect("Lua behavior fixture must pass");
}

fn run_request(rendered: &str, headers: &[(&str, &str)], env: &[(&str, &str)]) -> Lua {
    let lua = Lua::new();
    let list = lua.create_table().expect("header list");
    for (index, (name, value)) in headers.iter().enumerate() {
        list.set(index + 1, [*name, *value]).expect("header pair");
    }
    lua.globals()
        .set("input_header_list", list)
        .expect("input headers");
    lua.globals()
        .set(
            "input_env",
            lua.create_table_from(env.iter().copied())
                .expect("environment"),
        )
        .expect("input environment");
    lua.load(data_plane_lua(rendered))
        .exec()
        .expect("load filter");
    lua.load(include_str!("fixtures/request_handle.lua"))
        .exec()
        .expect("execute request");
    lua
}

fn execute_cloud_slot_fixture(
    rendered: &str,
    provider: &str,
    request_path: &str,
    slot_env: &str,
    current_key: &str,
) {
    let script = format!(
        "{}\n{}",
        data_plane_lua(rendered),
        include_str!("fixtures/cloud_slot_guard.lua")
    )
    .replace(
        "__EXPECTED_SLOT__",
        &gm_miner_cli::slots::derive_slot_id(provider, current_key, "test-node-secret-0001")
            .expect("current HMAC slot"),
    )
    .replace(
        "__OLD_SLOT__",
        &gm_miner_cli::slots::derive_slot_id(
            provider,
            "retired-cloud-key",
            "test-node-secret-0001",
        )
        .expect("old HMAC slot"),
    )
    .replace("__SLOT_ENV__", slot_env)
    .replace("__PROVIDER__", provider)
    .replace("__REQUEST_PATH__", request_path);
    execute_lua(&script);
}

fn cloud_config(provider: &str) -> String {
    let vars = if provider == "openai" {
        [
            ("OPENAI_UPSTREAM", "azure"),
            (
                "AZURE_OPENAI_ENDPOINT",
                "https://gm-resource.openai.azure.com/",
            ),
            ("AZURE_OPENAI_API_KEY", "azure-key"),
        ]
    } else {
        [
            ("ANTHROPIC_UPSTREAM", "foundry"),
            (
                "AZURE_FOUNDRY_ENDPOINT",
                "https://gm-resource.services.ai.azure.com/",
            ),
            ("AZURE_FOUNDRY_API_KEY", "foundry-key"),
        ]
    };
    let (status, _, stderr, rendered) = render_envoy(vars);
    assert!(status.success(), "render failed: {stderr}");
    rendered
}

struct CloudRoute<'a> {
    provider: &'a str,
    path: &'a str,
    egress: &'a str,
    host: &'a str,
    auth: &'a str,
    env: &'a str,
}

fn assert_cloud_route(expected: &CloudRoute<'_>) {
    let CloudRoute {
        provider,
        path,
        egress,
        host,
        auth,
        env,
    } = *expected;
    let rendered = cloud_config(provider);
    let parsed = config(&rendered);
    let selected = route(&parsed, provider, path);
    assert_eq!(selected["route"]["cluster"], provider);
    assert_eq!(selected["route"]["host_rewrite_literal"], host);
    assert_eq!(selected["route"]["regex_rewrite"]["substitution"], egress);
    assert_eq!(selected["route"]["timeout"], "1800s");
    let added = selected["request_headers_to_add"]
        .as_array()
        .expect("route credentials");
    let credential = added
        .iter()
        .find(|header| header["header"]["key"] == auth)
        .expect("auth header");
    assert_eq!(
        credential["header"]["value"],
        format!("%ENVIRONMENT({env})%")
    );
    assert_eq!(credential["append_action"], "OVERWRITE_IF_EXISTS_OR_ADD");
    for header in [
        "authorization",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "x-gm-provider",
    ] {
        assert!(
            selected["request_headers_to_remove"]
                .as_array()
                .expect("removed headers")
                .contains(&json!(header)),
            "route must remove caller {header}"
        );
    }
    assert_tls(&parsed, provider, host);
    let filters = ingress(&parsed)["http_filters"]
        .as_array()
        .expect("filters")
        .iter()
        .map(|filter| filter["name"].as_str().expect("filter name"))
        .collect::<Vec<_>>();
    assert_eq!(
        filters,
        [
            "envoy.filters.http.lua",
            "envoy.filters.http.local_ratelimit",
            "envoy.filters.http.router"
        ]
    );
    execute_cloud_slot_fixture(
        &rendered,
        provider,
        path,
        env,
        if provider == "openai" {
            "azure-key"
        } else {
            "foundry-key"
        },
    );
}

#[test]
fn azure_chat_forwards_to_tls_cluster_after_executing_slot_and_auth_guards() {
    assert_cloud_route(&CloudRoute {
        provider: "openai",
        path: "/v1/chat/completions",
        egress: "/openai/v1/chat/completions",
        host: "gm-resource.openai.azure.com",
        auth: "api-key",
        env: "GM_OPENAI_KEY_SLOT_1",
    });
}

#[test]
fn foundry_messages_forwards_to_tls_cluster_after_executing_slot_and_auth_guards() {
    assert_cloud_route(&CloudRoute {
        provider: "anthropic",
        path: "/v1/messages",
        egress: "/anthropic/v1/messages",
        host: "gm-resource.services.ai.azure.com",
        auth: "x-api-key",
        env: "GM_ANTHROPIC_KEY_SLOT_1",
    });
}

#[test]
fn azure_responses_is_rejected_with_the_typed_400() {
    let parsed = config(&cloud_config("openai"));
    let rejected = route(&parsed, "openai", "/v1/responses?api-version=preview");
    assert_eq!(rejected["direct_response"]["status"], 400);
    let body: Value = serde_json::from_str(
        rejected["direct_response"]["body"]["inline_string"]
            .as_str()
            .expect("body"),
    )
    .expect("typed error");
    assert_eq!(body["error"]["type"], "gm_unqualified_surface");
    assert!(rejected.get("route").is_none());
    assert_eq!(
        route(&parsed, "openai", "/v1/embeddings")["direct_response"]["status"],
        501
    );
}

#[test]
fn bedrock_mantle_routes_through_adapter_with_an_authenticated_slot() {
    const EXECUTION_POLICY_HEADER: &str = "x-gm-execution-policy";
    const EXECUTION_POLICY: &str = "exact-canonical-no-replay-v1";
    const MODEL_BINDING_REVISION_HEADER: &str = "x-gm-model-binding-revision";

    let (status, _, stderr, rendered) = render_envoy([
        ("ANTHROPIC_UPSTREAM", "bedrock"),
        ("BEDROCK_REGION", "us-east-1"),
        ("BEDROCK_API_KEY", "bedrock-key"),
    ]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    let selected = ingress(&parsed)["route_config"]["virtual_hosts"][0]["routes"]
        .as_array()
        .expect("routes")
        .iter()
        .find(|candidate| {
            candidate["match"]["path"] == "/v1/messages"
                && candidate["match"]["headers"]
                    .as_array()
                    .is_some_and(|headers| {
                        headers.iter().any(|header| {
                            header["name"] == ":method" && header["string_match"]["exact"] == "POST"
                        })
                    })
        })
        .expect("exact Bedrock Messages POST route");
    assert_eq!(selected["route"]["cluster"], "bedrock_mantle_adapter");
    assert!(selected["route"]["retry_policy"].is_null());
    assert!(!selected["request_headers_to_add"]
        .as_array()
        .expect("added headers")
        .iter()
        .any(|header| header["header"]["key"] == EXECUTION_POLICY_HEADER));
    assert!(selected["request_headers_to_remove"]
        .as_array()
        .expect("removed headers")
        .contains(&json!("x-envoy-retry-on")));
    execute_cloud_slot_fixture(
        &rendered,
        "anthropic",
        "/v1/messages",
        "GM_ANTHROPIC_KEY_SLOT_1",
        "bedrock-key",
    );
    let bedrock_slot =
        gm_miner_cli::slots::derive_slot_id("anthropic", "bedrock-key", "test-node-secret-0001")
            .expect("Bedrock provider slot");
    let lua = run_request(
        &rendered,
        &[
            (":method", "POST"),
            (":path", "/v1/messages"),
            ("x-gm-provider", "anthropic"),
            ("x-gm-node-key", "test-node-secret-0001"),
            ("x-gm-upstream-slot", &bedrock_slot),
            (EXECUTION_POLICY_HEADER, EXECUTION_POLICY),
            (MODEL_BINDING_REVISION_HEADER, "17"),
            ("x-envoy-retry-on", "5xx"),
        ],
        &[("GM_ANTHROPIC_KEY_SLOT_1", "bedrock-key")],
    );
    assert_eq!(
        lua.globals()
            .get::<Option<String>>("response_status")
            .expect("status"),
        None
    );
    let forwarded_headers = lua
        .globals()
        .get::<mlua::Table>("input_headers")
        .expect("forwarded headers");
    assert_eq!(
        forwarded_headers
            .get::<Option<String>>(EXECUTION_POLICY_HEADER)
            .expect("execution policy"),
        Some(EXECUTION_POLICY.to_owned())
    );
    assert_eq!(
        forwarded_headers
            .get::<Option<String>>(MODEL_BINDING_REVISION_HEADER)
            .expect("model-binding revision"),
        Some("17".to_owned())
    );
    assert!(forwarded_headers
        .get::<Option<String>>("x-envoy-retry-on")
        .expect("retry header")
        .is_none());
}

const RUNTIME_SECRET: &str = "runtime/secret+key";

#[test]
fn runtime_only_messages_uses_the_anthropic_slot() {
    let (status, _, stderr, rendered) = render_envoy([
        ("ANTHROPIC_UPSTREAM", "bedrock"),
        ("BEDROCK_RUNTIME_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
        ("BEDROCK_RUNTIME_SECRET_ACCESS_KEY", RUNTIME_SECRET),
    ]);
    assert!(status.success(), "render failed: {stderr}");
    assert!(!rendered.contains(RUNTIME_SECRET));
    assert_eq!(
        route(&config(&rendered), "anthropic", "/v1/messages")["route"]["cluster"],
        "bedrock_runtime_adapter"
    );
    execute_cloud_slot_fixture(
        &rendered,
        "anthropic",
        "/v1/messages",
        "GM_ANTHROPIC_KEY_SLOT_1",
        RUNTIME_SECRET,
    );
}

fn runtime_request(rendered: &str, method: &str, path: &str) -> Lua {
    let slot =
        gm_miner_cli::slots::derive_slot_id("amazon", RUNTIME_SECRET, "test-node-secret-0001")
            .expect("Bedrock Runtime slot");
    run_request(
        rendered,
        &[
            (":method", method),
            (":path", path),
            ("x-gm-provider", "amazon"),
            ("x-gm-node-key", "test-node-secret-0001"),
            ("x-gm-upstream-slot", &slot),
            ("x-gm-execution-policy", "exact-canonical-no-replay-v1"),
            ("x-gm-model-binding-revision", "17"),
            ("authorization", "caller-secret"),
            ("x-envoy-retry-on", "5xx"),
        ],
        &[("GM_AMAZON_KEY_SLOT_1", RUNTIME_SECRET)],
    )
}

#[test]
fn bedrock_runtime_routes_through_its_adapter_with_an_authenticated_slot() {
    let (status, _, stderr, rendered) = render_envoy([
        ("BEDROCK_RUNTIME_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
        ("BEDROCK_RUNTIME_SECRET_ACCESS_KEY", RUNTIME_SECRET),
    ]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    let runtime_routes: Vec<&Value> = ingress(&parsed)["route_config"]["virtual_hosts"][0]
        ["routes"]
        .as_array()
        .expect("routes")
        .iter()
        .filter(|candidate| candidate["route"]["cluster"] == "bedrock_runtime_adapter")
        .collect();
    assert_eq!(runtime_routes.len(), 1, "{runtime_routes:?}");
    let selected = runtime_routes[0];
    assert_eq!(selected["match"]["path"], "/v1/chat/completions");
    assert_eq!(
        selected["match"]["headers"],
        json!([
            {"name": ":method", "string_match": {"exact": "POST"}},
            {"name": "x-gm-provider", "string_match": {"exact": "amazon"}},
        ])
    );
    assert!(selected["route"]["retry_policy"].is_null());
    let removed = selected["request_headers_to_remove"]
        .as_array()
        .expect("removed headers");
    for header in ["authorization", "x-envoy-retry-on"] {
        assert!(removed.contains(&json!(header)), "{header} not removed");
    }
    assert_eq!(
        route(&parsed, "amazon", "/v1/messages")["direct_response"]["status"],
        501
    );
    execute_cloud_slot_fixture(
        &rendered,
        "amazon",
        "/v1/chat/completions",
        "GM_AMAZON_KEY_SLOT_1",
        RUNTIME_SECRET,
    );

    let lua = runtime_request(&rendered, "POST", "/v1/chat/completions");
    lua.load(
        r#"
        assert(response_status == nil)
        assert(input_headers["x-gm-execution-policy"] == "exact-canonical-no-replay-v1")
        assert(input_headers["x-gm-model-binding-revision"] == "17")
        assert(input_headers.authorization == nil)
        assert(input_headers["x-envoy-retry-on"] == nil)
        assert(output_metadata.authenticated == true)
    "#,
    )
    .exec()
    .expect("runtime request keeps the execution headers");

    let lua = runtime_request(&rendered, "GET", "/v1/chat/completions");
    lua.load(
        r#"
        assert(input_headers["x-gm-execution-policy"] == nil)
        assert(input_headers["x-gm-model-binding-revision"] == nil)
    "#,
    )
    .exec()
    .expect("only the POST route keeps the execution headers");
}

#[test]
fn without_runtime_credentials_amazon_is_not_configured() {
    let (status, _, stderr, rendered) = render_envoy([("GOOGLE_API_KEY", "google-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    let unrouted = route(&parsed, "amazon", "/v1/chat/completions");
    assert_eq!(unrouted["direct_response"]["status"], 501);
    assert!(!rendered.contains("bedrock_runtime_adapter"));
}

#[test]
fn direct_anthropic_route_strips_the_generic_execution_policy() {
    const EXECUTION_POLICY_HEADER: &str = "x-gm-execution-policy";
    const EXECUTION_POLICY: &str = "exact-canonical-no-replay-v1";
    const MODEL_BINDING_REVISION_HEADER: &str = "x-gm-model-binding-revision";
    let (status, _, stderr, rendered) = render_envoy([("ANTHROPIC_API_KEY", "direct-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let direct_slot =
        gm_miner_cli::slots::derive_slot_id("anthropic", "direct-key", "test-node-secret-0001")
            .expect("direct Anthropic slot");
    let direct_lua = run_request(
        &rendered,
        &[
            (":method", "POST"),
            (":path", "/v1/messages"),
            ("x-gm-provider", "anthropic"),
            ("x-gm-node-key", "test-node-secret-0001"),
            ("x-gm-upstream-slot", &direct_slot),
            (EXECUTION_POLICY_HEADER, EXECUTION_POLICY),
            (MODEL_BINDING_REVISION_HEADER, "17"),
        ],
        &[("GM_ANTHROPIC_KEY_SLOT_1", "direct-key")],
    );
    let direct_headers = direct_lua
        .globals()
        .get::<mlua::Table>("input_headers")
        .expect("direct headers");
    assert!(direct_headers
        .get::<Option<String>>(EXECUTION_POLICY_HEADER)
        .expect("stripped direct execution policy")
        .is_none());
    assert!(direct_headers
        .get::<Option<String>>(MODEL_BINDING_REVISION_HEADER)
        .expect("stripped direct model-binding revision")
        .is_none());
}

#[test]
fn cloud_requests_pass_bodies_unread_and_strip_internal_headers() {
    for (provider, key, slot_env, path) in [
        (
            "openai",
            "azure-key",
            "GM_OPENAI_KEY_SLOT_1",
            "/v1/chat/completions",
        ),
        (
            "anthropic",
            "foundry-key",
            "GM_ANTHROPIC_KEY_SLOT_1",
            "/v1/messages",
        ),
    ] {
        let slot = gm_miner_cli::slots::derive_slot_id(provider, key, "test-node-secret-0001")
            .expect("slot");
        let lua = run_request(
            &cloud_config(provider),
            &[
                (":path", path),
                ("x-gm-provider", provider),
                ("x-gm-node-key", "test-node-secret-0001"),
                ("x-gm-upstream-slot", &slot),
                ("x-gm-request-id", "request-123"),
                ("x-gm-product", "product"),
                ("x-gm-gateway-sig", "signature"),
                ("x-gm-upstream-model", "caller-model"),
                ("x-gm-private", "private"),
                ("authorization", "caller-secret"),
                ("api-key", "caller-key"),
                ("x-api-key", "caller-key"),
                ("x-goog-api-key", "caller-key"),
            ],
            &[(slot_env, key)],
        );
        lua.load(
            r#"
            assert(response_status == nil)
            assert(input_headers["x-gm-provider"] ~= nil)
            for name in pairs(input_headers) do
              assert(name:sub(1, 5) ~= "x-gm-" or name == "x-gm-provider")
            end
            assert(input_headers.authorization == nil)
            assert(input_headers["api-key"] == nil)
            assert(input_headers["x-api-key"] == nil)
            assert(input_headers["x-goog-api-key"] == nil)
            assert(output_metadata.request_id == "request-123")
            assert(output_metadata.authenticated == true)
        "#,
        )
        .exec()
        .expect("sanitized cloud request");
    }
}

#[test]
fn direct_keys_select_hmac_slots_replace_credentials_and_reject_retired_slots() {
    let (status, _, stderr, rendered) = render_envoy([("OPENAI_API_KEY", "key-one;key-two")]);
    assert!(status.success(), "render failed: {stderr}");
    for (key, env) in [
        ("key-one", "GM_OPENAI_KEY_SLOT_1"),
        ("key-two", "GM_OPENAI_KEY_SLOT_2"),
    ] {
        let slot = gm_miner_cli::slots::derive_slot_id("openai", key, "test-node-secret-0001")
            .expect("slot");
        let lua = run_request(
            &rendered,
            &[
                (":path", "/v1/responses"),
                ("x-gm-provider", "openai"),
                ("x-gm-node-key", "test-node-secret-0001"),
                ("x-gm-upstream-slot", &slot),
                ("authorization", "caller-secret"),
                ("api-key", "caller-key"),
            ],
            &[(env, key)],
        );
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status"),
            None
        );
        let headers = lua
            .globals()
            .get::<mlua::Table>("input_headers")
            .expect("headers");
        assert_eq!(
            headers.get::<String>("authorization").expect("auth"),
            format!("Bearer {key}")
        );
        assert_eq!(
            headers
                .get::<Option<String>>("api-key")
                .expect("caller key"),
            None
        );
    }
    let lua = run_request(
        &rendered,
        &[
            (":path", "/v1/responses"),
            ("x-gm-provider", "openai"),
            ("x-gm-node-key", "test-node-secret-0001"),
            ("x-gm-upstream-slot", "retired-slot"),
        ],
        &[],
    );
    assert_eq!(
        lua.globals()
            .get::<String>("response_status")
            .expect("status"),
        "421"
    );
}

#[test]
fn token_shaped_node_secret_authenticates_as_an_inert_literal() {
    // A live token: a renderer that rescanned inserted values would expand it.
    let secret = "__GM_SLOT_CONFIG__";
    let (status, _, stderr, rendered) = render_envoy([
        ("GM_NODE_SECRET", secret),
        ("ANTHROPIC_API_KEY", "direct-key"),
    ]);
    assert!(status.success(), "render failed: {stderr}");
    let lua = run_request(
        &rendered,
        &[(":path", "/v1/messages"), ("x-gm-node-key", secret)],
        &[],
    );
    assert_eq!(
        lua.globals()
            .get::<Option<String>>("response_status")
            .expect("status"),
        None
    );
    let lua = run_request(
        &rendered,
        &[(":path", "/v1/messages"), ("x-gm-node-key", "wrong-secret")],
        &[],
    );
    assert_eq!(
        lua.globals()
            .get::<String>("response_status")
            .expect("status"),
        "401"
    );
    lua.load("assert(next(output_metadata) == nil)")
        .exec()
        .expect("no unauthenticated metadata");
}

#[test]
fn public_attestation_and_legacy_direct_requests_remain_usable() {
    let (status, _, stderr, rendered) =
        render_envoy([("GM_NODE_SECRET", ""), ("OPENAI_API_KEY", "legacy")]);
    assert!(status.success(), "render failed: {stderr}");
    let lua = run_request(
        &rendered,
        &[(":path", "/v1/responses"), ("x-gm-provider", "openai")],
        &[("OPENAI_API_KEY", "legacy")],
    );
    lua.load(
        "assert(response_status == nil); assert(input_headers.authorization == 'Bearer legacy')",
    )
    .exec()
    .expect("legacy direct key");
    let lua = run_request(
        &cloud_config("openai"),
        &[(":path", "/attestation/info?nonce=test")],
        &[],
    );
    lua.load("assert(response_status == nil); assert(next(output_metadata) == nil)")
        .exec()
        .expect("public attestation");
}

fn listener<'a>(config: &'a Value, name: &str) -> &'a Value {
    config["static_resources"]["listeners"]
        .as_array()
        .expect("listeners")
        .iter()
        .find(|listener| listener["name"] == name)
        .expect("listener")
}

fn seconds(duration: &Value) -> u64 {
    duration
        .as_str()
        .and_then(|text| text.strip_suffix('s'))
        .and_then(|secs| secs.parse().ok())
        .expect("duration in whole seconds")
}

/// The gm gateway's miner-client pool idle timeout (`DEFAULT_POOL_IDLE_TIMEOUT` in gm's
/// `gateway/src/miner_client/mod.rs`). Envoy's idle timeout must exceed it so the gateway
/// always closes an idle pooled connection before Envoy does.
const GATEWAY_POOL_IDLE_TIMEOUT_SECS: u64 = 300;

#[test]
fn ingress_bounds_handshakes_headers_and_idle_connections_but_not_streams() {
    let parsed = config(&cloud_config("openai"));
    let chain = &listener(&parsed, "ingress")["filter_chains"][0];
    assert_eq!(seconds(&chain["transport_socket_connect_timeout"]), 10);

    let hcm = ingress(&parsed);
    assert_eq!(seconds(&hcm["request_headers_timeout"]), 10);
    let idle = seconds(&hcm["common_http_protocol_options"]["idle_timeout"]);
    assert!(
        idle > GATEWAY_POOL_IDLE_TIMEOUT_SECS,
        "idle timeout {idle}s must outlast the gateway's pooled connections"
    );
    assert_eq!(seconds(&hcm["stream_idle_timeout"]), 1800);
    // A long generation streams for tens of minutes and an upload can be large; none of
    // these caps may be set, or they would cut a live request.
    for field in ["request_timeout", "max_stream_duration"] {
        assert!(hcm[field].is_null(), "{field} would cut long requests");
    }
    for field in ["max_connection_duration", "max_stream_duration"] {
        assert!(
            hcm["common_http_protocol_options"][field].is_null(),
            "{field} would cut long requests"
        );
    }
}

#[test]
fn metrics_listener_has_its_own_connection_limit_and_timeouts() {
    let parsed = config(&cloud_config("openai"));
    let filters = listener(&parsed, "metrics")["filter_chains"][0]["filters"]
        .as_array()
        .expect("metrics filters");
    assert_eq!(filters[0]["name"], "envoy.filters.network.connection_limit");
    let max = filters[0]["typed_config"]["max_connections"]
        .as_u64()
        .expect("max_connections");
    assert!(
        (1..=256).contains(&max),
        "metrics limit {max} must stay small"
    );
    let hcm = &filters[1]["typed_config"];
    assert_eq!(seconds(&hcm["request_headers_timeout"]), 10);
    assert!(seconds(&hcm["common_http_protocol_options"]["idle_timeout"]) > 0);
}

#[test]
fn attestation_route_has_its_own_enforced_rate_limit() {
    let parsed = config(&cloud_config("openai"));
    let route = route(&parsed, "", "/attestation/info");
    assert_eq!(route["route"]["cluster"], "attestd");
    let limit = &route["typed_per_filter_config"]["envoy.filters.http.local_ratelimit"];
    for gate in ["filter_enabled", "filter_enforced"] {
        assert_eq!(limit[gate]["default_value"]["numerator"], 100, "{gate}");
        assert_eq!(
            limit[gate]["default_value"]["denominator"], "HUNDRED",
            "{gate}"
        );
    }
    let bucket = &limit["token_bucket"];
    assert_eq!(seconds(&bucket["fill_interval"]), 1);
    // The registry probes a worker at most about twice a minute; the bucket must leave it
    // wide room while keeping quote generation bounded.
    let per_second = bucket["tokens_per_fill"].as_u64().expect("tokens_per_fill");
    let burst = bucket["max_tokens"].as_u64().expect("max_tokens");
    assert!((1..=10).contains(&per_second), "sustained {per_second}/s");
    assert!((per_second..=50).contains(&burst), "burst {burst}");
}

#[test]
fn every_upstream_tls_cluster_allows_tls_1_3() {
    let (status, _, stderr, rendered) = render_envoy([("GOOGLE_API_KEY", "google-key")]);
    assert!(status.success(), "render failed: {stderr}");
    // Only direct Anthropic delegates upstream TLS to the Go forwarder.
    assert_upstream_tls_versions(&rendered, 9);
    assert_upstream_tls_versions(&cloud_config("openai"), 9);
    assert_upstream_tls_versions(&cloud_config("anthropic"), 10);
}

fn assert_upstream_tls_versions(rendered: &str, minimum_clusters: usize) {
    let parsed = config(rendered);
    let tls_clusters = parsed["static_resources"]["clusters"]
        .as_array()
        .expect("clusters")
        .iter()
        .filter(|cluster| {
            cluster["transport_socket"]["typed_config"]["@type"]
                == "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext"
        })
        .collect::<Vec<_>>();
    assert!(
        tls_clusters.len() >= minimum_clusters,
        "only {} TLS clusters rendered, expected at least {minimum_clusters}",
        tls_clusters.len()
    );
    for cluster in tls_clusters {
        assert_eq!(
            cluster["transport_socket"]["typed_config"]["common_tls_context"]["tls_params"],
            json!({
                "tls_minimum_protocol_version": "TLSv1_2",
                "tls_maximum_protocol_version": "TLSv1_3"
            }),
            "cluster {} keeps the TLS 1.2-only default",
            cluster["name"]
        );
    }
}

#[test]
fn direct_routes_preserve_native_paths_and_upstream_transport_contracts() {
    let (status, _, stderr, rendered) = render_envoy([("GOOGLE_API_KEY", "google-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    for (provider, host, path) in [
        ("openai", "api.openai.com", "/v1/responses"),
        (
            "gemini",
            "generativelanguage.googleapis.com",
            "/v1beta/models/gemini:generateContent",
        ),
        ("engy", "api.engy.ai", "/v1/chat/completions"),
        ("moonmath", "zro.moonmath.ai", "/v1/chat/completions"),
    ] {
        let selected = route(&parsed, provider, path);
        assert_eq!(selected["route"]["cluster"], provider);
        assert_eq!(selected["route"]["host_rewrite_literal"], host);
        assert!(selected["route"].get("regex_rewrite").is_none());
        assert_tls(&parsed, provider, host);
    }
    let anthropic_route = route(&parsed, "anthropic", "/v1/messages");
    assert_eq!(anthropic_route["route"]["cluster"], "anthropic");
    assert!(anthropic_route["route"].get("regex_rewrite").is_none());
    assert_eq!(
        anthropic_route["route"]["host_rewrite_literal"],
        "api.anthropic.com"
    );
    assert_eq!(anthropic_route["route"]["timeout"], "1800s");
    assert_eq!(anthropic_route["route"]["retry_policy"]["num_retries"], 1);
    let anthropic = cluster(&parsed, "anthropic");
    assert_eq!(anthropic["type"], "STATIC");
    assert!(anthropic.get("transport_socket").is_none());
    assert_eq!(
        anthropic["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
            ["pipe"]["path"],
        "/var/lib/gm-miner/anthropic-forwarder/forwarder.sock"
    );
    assert_eq!(
        anthropic["typed_extension_protocol_options"]
            ["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"]
            ["common_http_protocol_options"]["idle_timeout"],
        "60s"
    );
    for provider in ["openai", "gemini", "engy", "moonmath"] {
        assert_eq!(
            cluster(&parsed, provider)["typed_extension_protocol_options"]
                ["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"]["explicit_http_config"]
                ["http2_protocol_options"],
            json!({
                "max_concurrent_streams": 32,
                "connection_keepalive": {"interval": "30s", "timeout": "10s"}
            })
        );
        let common = &cluster(&parsed, provider)["typed_extension_protocol_options"]
            ["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"]
            ["common_http_protocol_options"];
        if provider == "engy" {
            assert_eq!(common, &json!({"max_requests_per_connection": 1}));
        } else {
            assert!(common.is_null(), "{provider} reuses connections");
        }
    }
}

#[test]
fn near_only_passes_approved_source_models_to_the_local_verifier() {
    let (status, _, stderr, rendered) = render_envoy([("NEAR_API_KEY", "near-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    assert_eq!(
        route(&parsed, "near", "/v1/chat/completions")["route"]["cluster"],
        "near_verify_proxy"
    );
    for model in [
        "Qwen/Qwen3.8-27B",
        "z-ai/glm-5.3-flash",
        "unapproved-source",
    ] {
        let lua = run_request(
            &rendered,
            &[
                (":path", "/v1/chat/completions"),
                ("x-gm-provider", "near"),
                ("x-gm-node-key", "test-node-secret-0001"),
                ("x-gm-upstream-model", model),
            ],
            &[("GM_NEAR_KEY_SLOT_1", "near-key")],
        );
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status"),
            (model == "unapproved-source").then(|| "400".to_owned())
        );
        if model != "unapproved-source" {
            let headers = lua
                .globals()
                .get::<mlua::Table>("input_headers")
                .expect("headers");
            assert_eq!(
                headers
                    .get::<String>("x-gm-upstream-model")
                    .expect("selector"),
                model,
                "the approved model must reach the local verifier"
            );
        }
    }
}

const FLUX_KLEIN_MODEL: &str = "black-forest-labs/FLUX.2-klein-4B";

#[test]
fn near_images_generations_routes_through_the_measured_verifier() {
    let (status, _, stderr, rendered) = render_envoy([("NEAR_API_KEY", "near-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    let images = route(&parsed, "near", "/v1/images/generations");
    assert_eq!(images["route"]["cluster"], "near_verify_proxy");
    assert!(images["route"].get("host_rewrite_literal").is_none());
    assert!(images["route"].get("regex_rewrite").is_none());
    let chat = route(&parsed, "near", "/v1/chat/completions");
    assert_eq!(images["route"]["timeout"], chat["route"]["timeout"]);
    assert_eq!(
        images["request_headers_to_remove"],
        chat["request_headers_to_remove"]
    );
    assert_ne!(
        route(&parsed, "near", "/v1/images/edits")["route"]["cluster"],
        "near_verify_proxy",
        "only the two closed-list inference paths reach the verifier"
    );
}

#[test]
fn near_images_gate_admits_flux_klein_and_still_rejects_unknown_models() {
    let (status, _, stderr, rendered) = render_envoy([("NEAR_API_KEY", "near-key")]);
    assert!(status.success(), "render failed: {stderr}");
    for (model, expected_status) in [
        (FLUX_KLEIN_MODEL, None),
        ("unapproved-source", Some("400".to_owned())),
    ] {
        let lua = run_request(
            &rendered,
            &[
                (":path", "/v1/images/generations"),
                ("x-gm-provider", "near"),
                ("x-gm-node-key", "test-node-secret-0001"),
                ("x-gm-upstream-model", model),
                ("x-gm-request-id", "request-123"),
                ("authorization", "caller-secret"),
            ],
            &[("GM_NEAR_KEY_SLOT_1", "near-key")],
        );
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status"),
            expected_status,
            "{model} on the images path"
        );
        if expected_status.is_some() {
            continue;
        }
        let headers = lua
            .globals()
            .get::<mlua::Table>("input_headers")
            .expect("headers");
        assert_eq!(
            headers
                .get::<Option<String>>("x-gm-upstream-model")
                .expect("selector"),
            Some(FLUX_KLEIN_MODEL.to_owned()),
            "the validated selector must survive to the loopback verifier"
        );
        assert_eq!(
            headers.get::<String>("authorization").expect("auth"),
            "Bearer near-key"
        );
        assert_eq!(
            headers
                .get::<Option<String>>("x-gm-request-id")
                .expect("internal header"),
            None
        );
    }
}

#[test]
fn kubetee_chat_and_models_reach_only_the_measured_verifier() {
    let (status, _, stderr, rendered) = render_envoy([("KUBETEE_API_KEY", "kt-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    for path in ["/v1/chat/completions?trace=1", "/v1/models"] {
        let selected = route(&parsed, "kubetee", path);
        assert_eq!(
            selected["route"]["cluster"], "kubetee_verify_proxy",
            "{path}"
        );
        assert_eq!(selected["route"]["timeout"], "1800s");
        assert!(selected["route"].get("retry_policy").is_none(), "{path}");
        assert!(selected["route"].get("host_rewrite_literal").is_none());
    }
    for path in ["/v1/completions", "/v1/embeddings", "/v1/responses"] {
        assert!(
            route(&parsed, "kubetee", path)
                .get("direct_response")
                .is_some(),
            "{path} must not reach KubeTEE unverified"
        );
    }
    let bind: std::net::SocketAddr = gm_miner_attestd::kubetee_verify::BIND_ADDR
        .parse()
        .expect("verifier bind address");
    let endpoint = &cluster(&parsed, "kubetee_verify_proxy")["load_assignment"]["endpoints"][0]
        ["lb_endpoints"][0]["endpoint"]["address"]["socket_address"];
    assert_eq!(endpoint["address"], bind.ip().to_string());
    assert_eq!(endpoint["port_value"], bind.port());
}

#[test]
fn kubetee_media_routes_use_only_the_measured_verifier_without_retries() {
    let (status, _, stderr, rendered) = render_envoy([("KUBETEE_API_KEY", "kt-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    assert!(parsed["static_resources"]["clusters"]
        .as_array()
        .expect("clusters")
        .iter()
        .all(|cluster| cluster["name"] != "kubetee"));
    for path in [
        "/v1/images/generations",
        "/v1/videos",
        "/v1/videos/video-id",
        "/v1/videos/video-id/content",
    ] {
        let selected = route(&parsed, "kubetee", path);
        assert_eq!(
            selected["route"]["cluster"], "kubetee_verify_proxy",
            "{path}"
        );
        assert_eq!(selected["route"]["timeout"], "1800s", "{path}");
        assert!(selected["route"].get("retry_policy").is_none(), "{path}");
        assert!(selected["route"].get("hedge_policy").is_none(), "{path}");
        assert!(
            selected["route"].get("host_rewrite_literal").is_none(),
            "{path}"
        );
    }
    let unsupported = route(&parsed, "kubetee", "/v1/images/edits");
    assert_eq!(unsupported["direct_response"]["status"], 400);
}

fn kubetee_request(rendered: &str, path: &str, selector: Option<&str>) -> Lua {
    let method = if path == "/v1/models" || path.starts_with("/v1/videos/") {
        "GET"
    } else {
        "POST"
    };
    let mut headers = vec![
        (":method", method),
        (":path", path),
        ("x-gm-provider", "kubetee"),
        ("x-gm-node-key", "test-node-secret-0001"),
        ("authorization", "caller-secret"),
        ("x-envoy-retry-on", "5xx"),
        ("x-envoy-retry-grpc-on", "unavailable"),
        ("x-envoy-max-retries", "4"),
        ("x-envoy-hedge-on-per-try-timeout", "true"),
    ];
    if let Some(selector) = selector {
        headers.push(("x-gm-upstream-model", selector));
    }
    run_request(rendered, &headers, &[("GM_KUBETEE_KEY_SLOT_1", "kt-key")])
}

fn forwarded(lua: &Lua) -> Option<mlua::Table> {
    let status = lua
        .globals()
        .get::<Option<String>>("response_status")
        .expect("status");
    status.is_none().then(|| {
        lua.globals()
            .get::<mlua::Table>("input_headers")
            .expect("headers")
    })
}

#[test]
fn kubetee_chat_gate_admits_exactly_the_verifier_targets() {
    let (status, _, stderr, rendered) = render_envoy([("KUBETEE_API_KEY", "kt-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    for model in gm_miner_attestd::kubetee_verify::TARGETS {
        let lua = kubetee_request(&rendered, "/v1/chat/completions", Some(model));
        let headers = forwarded(&lua).expect("a target selector is forwarded");
        assert_eq!(
            headers
                .get::<Option<String>>("x-gm-upstream-model")
                .expect("selector"),
            Some(model.to_owned()),
            "the validated selector must survive to the loopback verifier"
        );
        assert_eq!(
            headers.get::<String>("authorization").expect("auth"),
            "Bearer kt-key"
        );
    }
    for model in [
        Some("minimax/h3"),
        Some("minimaxai/minimax-h3-tee"),
        Some("minimaxai/minimax-h3-image-tee"),
        Some("mistralai/mistral-large-4"),
        Some("ornith/ornith-1.5-397b"),
        Some("black-forest-labs/flux.2-klein-4b"),
        Some("moonshotai/kimi-k3.1-pro"),
        Some("z-ai/glm-5.3-tee"),
        Some("xiaomi/mimo-v2.6-pro-tee"),
        Some("moonshotai/kimi-k3.1-pro-tee,moonshotai/kimi-k3.1-pro-tee"),
        Some(""),
        None,
    ] {
        let lua = kubetee_request(&rendered, "/v1/chat/completions", model);
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status")
                .as_deref(),
            Some("400"),
            "{model:?}"
        );
    }
    let path = "/v1/models";
    assert_eq!(
        route(&parsed, "kubetee", path)["route"]["cluster"],
        "kubetee_verify_proxy"
    );
    for selector in [Some("moonshotai/kimi-k3.1-pro-tee"), None] {
        let lua = kubetee_request(&rendered, path, selector);
        let headers = forwarded(&lua).expect("model discovery accepts an optional selector");
        assert_eq!(
            headers
                .get::<Option<String>>("x-gm-upstream-model")
                .expect("selector"),
            None,
            "{path}"
        );
    }
}

#[test]
fn rendered_kubetee_lists_match_rust_in_both_directions() {
    use gm_miner_attestd::kubetee_verify::{IMAGE_MODELS, TARGETS, VIDEO_MODELS};
    let (status, _, stderr, rendered) = render_envoy([("KUBETEE_API_KEY", "kt-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let lua = Lua::new();
    let source = data_plane_lua(&rendered);
    let lists: mlua::Table = lua
        .load(format!("{source}\nreturn verified_models.kubetee"))
        .eval()
        .expect("rendered model lists");
    for (kind, models) in [
        ("chat", TARGETS.as_slice()),
        ("image", IMAGE_MODELS.as_slice()),
        ("video", VIDEO_MODELS.as_slice()),
    ] {
        let entries: mlua::Table = lists.get(kind).expect("model table");
        let actual = entries
            .pairs::<String, bool>()
            .collect::<mlua::Result<std::collections::BTreeMap<_, _>>>()
            .expect("model entries");
        let expected = models
            .iter()
            .map(|model| ((*model).to_owned(), true))
            .collect();
        assert_eq!(actual, expected, "{kind}");
    }
}

#[test]
fn kubetee_media_gate_admits_exactly_the_verifier_model_lists() {
    let (status, _, stderr, rendered) = render_envoy([("KUBETEE_API_KEY", "kt-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    for (paths, models) in [
        (
            &["/v1/images/generations"][..],
            gm_miner_attestd::kubetee_verify::IMAGE_MODELS.as_slice(),
        ),
        (
            &[
                "/v1/videos",
                "/v1/videos/video-id",
                "/v1/videos/video-id/content",
            ][..],
            gm_miner_attestd::kubetee_verify::VIDEO_MODELS.as_slice(),
        ),
    ] {
        for &path in paths {
            let missing = kubetee_request(&rendered, path, None);
            assert_eq!(
                missing
                    .globals()
                    .get::<String>("response_status")
                    .expect("status"),
                "400",
                "{path}"
            );
            assert_eq!(
                route(&parsed, "kubetee", path)["route"]["cluster"],
                "kubetee_verify_proxy",
                "{path}"
            );
            for &model in models {
                let lua = kubetee_request(&rendered, path, Some(model));
                let headers = forwarded(&lua).expect("an admitted media selector is forwarded");
                for name in [
                    "x-envoy-retry-on",
                    "x-envoy-retry-grpc-on",
                    "x-envoy-max-retries",
                    "x-envoy-hedge-on-per-try-timeout",
                ] {
                    assert!(
                        !headers.contains_key(name).expect("header lookup"),
                        "{path} retained {name}"
                    );
                }
                assert_eq!(
                    headers
                        .get::<Option<String>>("x-gm-upstream-model")
                        .expect("selector"),
                    Some(model.to_owned()),
                    "{path}"
                );
            }
        }
    }
    for (path, wrong_model) in [
        ("/v1/images/generations", "minimaxai/minimax-h3-tee"),
        ("/v1/videos", "minimaxai/minimax-h3-image-tee"),
        (
            "/v1/videos/video-id/content",
            "moonshotai/kimi-k3.1-pro-tee",
        ),
    ] {
        let lua = kubetee_request(&rendered, path, Some(wrong_model));
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status")
                .as_deref(),
            Some("400"),
            "{path}: {wrong_model}"
        );
    }
}

/// The gateway's model ids end in `-tee`. The ids it no longer serves, and
/// gateway models gm does not source, are refused at the gate.
#[test]
fn kubetee_chat_gate_refuses_names_the_gateway_no_longer_serves() {
    let (status, _, stderr, rendered) = render_envoy([("KUBETEE_API_KEY", "kt-key")]);
    assert!(status.success(), "render failed: {stderr}");
    for model in [
        "z-ai/glm-5.2",
        "z-ai/glm-5.3",
        "z-ai/glm-5.3-flash",
        "deepseek/deepseek-v4.1-flash",
        "deepseek/deepseek-v4.1-flash-1017",
        "moonshotai/kimi-k3",
        "moonshotai/kimi-k3.1-pro",
        "xiaomi/mimo-v2.6-pro",
        "qwen/qwen3.8-27b-tee",
        "sentence-transformers/all-minilm-l6-v2-tee",
        "Z-AI/GLM-5.3-TEE",
    ] {
        let lua = kubetee_request(&rendered, "/v1/chat/completions", Some(model));
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status")
                .as_deref(),
            Some("400"),
            "{model}"
        );
    }
    for model in gm_miner_attestd::kubetee_verify::TARGETS {
        assert!(model.ends_with("-tee"), "{model}");
    }
}

#[test]
fn internal_headers_are_stripped_without_changing_provider_or_near_routing() {
    let (status, _, stderr, rendered) = render_envoy([
        ("GOOGLE_API_KEY", "google-key"),
        ("NEAR_API_KEY", "near-key"),
    ]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    assert_eq!(
        cluster(&parsed, "anthropic")["typed_extension_protocol_options"]
            ["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"]["explicit_http_config"],
        json!({"http_protocol_options": {}})
    );
    for provider in [
        "openai",
        "gemini",
        "chutes",
        "zai",
        "moonshot",
        "deepinfra",
        "kubetee",
        "engy",
        "moonmath",
        "near",
        "benchmark",
    ] {
        let selector = if provider == "kubetee" {
            "moonshotai/kimi-k3.1-pro-tee"
        } else {
            "Qwen/Qwen3.8-27B"
        };
        for path in ["/v1/chat/completions?trace=1", "/v1/models"] {
            let lua = run_request(
                &rendered,
                &[
                    (":path", path),
                    ("x-gm-provider", provider),
                    ("x-gm-node-key", "test-node-secret-0001"),
                    ("x-gm-upstream-model", selector),
                    ("x-gm-private", "private"),
                    ("x-gm-request-id", "request-123"),
                    ("anthropic-beta", "caller-beta"),
                ],
                &[
                    ("GM_GEMINI_KEY_SLOT_1", "google-key"),
                    ("GM_NEAR_KEY_SLOT_1", "near-key"),
                ],
            );
            assert_eq!(
                lua.globals()
                    .get::<Option<String>>("response_status")
                    .expect("status"),
                None
            );
            let headers = lua
                .globals()
                .get::<mlua::Table>("input_headers")
                .expect("headers");
            let routed_provider = headers.get::<String>("x-gm-provider").expect("provider");
            let routed_path = headers.get::<String>(":path").expect("path");
            assert_eq!(routed_provider, provider);
            assert_eq!(routed_path, path);
            let selected = route(&parsed, &routed_provider, &routed_path);
            assert_eq!(
                selected["route"]["cluster"],
                match provider {
                    "near" => "near_verify_proxy",
                    "kubetee" => "kubetee_verify_proxy",
                    _ => provider,
                }
            );
            assert!(selected["request_headers_to_remove"]
                .as_array()
                .expect("removed headers")
                .contains(&json!("x-gm-provider")));
            let routed_selector = ((provider == "near" || provider == "kubetee")
                && path != "/v1/models")
                || provider == "chutes";
            assert_eq!(
                headers
                    .get::<Option<String>>("x-gm-upstream-model")
                    .expect("model"),
                routed_selector.then(|| selector.to_owned())
            );
            for pair in headers.pairs::<String, String>() {
                let (name, _) = pair.expect("header");
                assert!(
                    !name.starts_with("x-gm-")
                        || name == "x-gm-provider"
                        || (routed_selector && name == "x-gm-upstream-model"),
                    "{provider} leaked {name}"
                );
            }
            assert_eq!(
                headers
                    .get::<String>("anthropic-beta")
                    .expect("native header"),
                "caller-beta"
            );
        }
    }
}

#[test]
fn node_secret_carrying_lua_breakout_is_rejected_before_render() {
    // A node secret with a quote would close the `local expected = "..."` Lua
    // string literal in the buyer-facing Envoy filter and inject attacker code
    // onto the data path — invisible to attestation, since the CVM env is not
    // covered by compose_hash. The render must fail closed, emitting no config.
    let vars = [
        ("ANTHROPIC_API_KEY", "sk-ant-direct"),
        (
            "GM_NODE_SECRET",
            "x\"\nfunction envoy_on_response(handle) end\nlocal _y=\"z",
        ),
    ];
    // The start gate refuses it, and so does the script's own check behind it.
    for (args, expected) in [
        (&[][..], "GM_NODE_SECRET has a character it may not contain"),
        (&["--env-checked"][..], "GM_NODE_SECRET must match"),
    ] {
        let (status, _, stderr, rendered) = render_envoy_with_args(args, vars);
        assert!(
            !status.success(),
            "render must reject a node secret that can break out of the Lua literal"
        );
        assert!(
            stderr.contains(expected),
            "expected the validation error, got: {stderr}"
        );
        assert!(
            rendered.is_empty(),
            "a rejected render must emit no config at all"
        );
    }
}

#[test]
fn node_secret_valid_first_line_then_quote_is_rejected() {
    // Discriminates whole-string anchoring from a per-line bug: the first line
    // is a full valid match, so a `^`/`$` that anchored per line would accept
    // it. The embedded newline+quote must still be rejected.
    let vars = [
        ("ANTHROPIC_API_KEY", "sk-ant-direct"),
        ("GM_NODE_SECRET", "validsecret0123456\n\"payload"),
    ];
    for (args, expected) in [
        (&[][..], "GM_NODE_SECRET has a character it may not contain"),
        (&["--env-checked"][..], "GM_NODE_SECRET must match"),
    ] {
        let (status, _, stderr, _) = render_envoy_with_args(args, vars);
        assert!(
            !status.success(),
            "a value with any non-conforming line must be rejected"
        );
        assert!(stderr.contains(expected), "got: {stderr}");
    }
}

#[test]
fn no_node_secret_multikey_fails_fast() {
    let (status, _, stderr, _) = render_envoy([
        ("GM_NODE_SECRET", ""),
        ("ANTHROPIC_API_KEY", "sk-ant-a;sk-ant-b"),
    ]);
    assert!(
        !status.success(),
        "multi-key without a node secret must fail"
    );
    assert!(
        stderr.contains("GM_NODE_SECRET is unset"),
        "actionable error expected, got: {stderr}"
    );
    assert!(!stderr.contains("sk-ant-a"), "no key material in errors");
}

#[test]
fn foundry_rejects_endpoint_outside_the_documented_host_suffix() {
    for endpoint in [
        "https://gm-resource.openai.azure.com/",
        "https://gm-resource.cognitiveservices.azure.com/",
        "https://services.ai.azure.com.evil.example/",
        "http://gm-resource.services.ai.azure.com/",
    ] {
        let (status, _, stderr, _) = render_envoy([
            ("ANTHROPIC_UPSTREAM", "foundry"),
            ("AZURE_FOUNDRY_ENDPOINT", endpoint),
            ("AZURE_FOUNDRY_API_KEY", "foundry-key"),
        ]);
        assert!(!status.success(), "{endpoint} should be rejected");
        assert!(
            stderr.contains("Microsoft Foundry") || stderr.contains("AZURE_FOUNDRY_ENDPOINT"),
            "unexpected stderr for {endpoint}: {stderr}"
        );
    }
}

#[test]
fn foundry_requires_endpoint_and_single_slot_key() {
    let (status, _, stderr, _) = render_envoy([
        ("ANTHROPIC_UPSTREAM", "foundry"),
        ("AZURE_FOUNDRY_API_KEY", "foundry-key"),
    ]);
    assert!(!status.success(), "missing endpoint should fail");
    assert!(
        stderr.contains("AZURE_FOUNDRY_ENDPOINT must be set"),
        "unexpected stderr: {stderr}"
    );

    let vars = [
        ("ANTHROPIC_UPSTREAM", "foundry"),
        (
            "AZURE_FOUNDRY_ENDPOINT",
            "https://gm-resource.services.ai.azure.com/",
        ),
        ("AZURE_FOUNDRY_API_KEY", "key-one;key-two"),
    ];
    // The start gate refuses it, and so does the script's own check behind it.
    for (args, expected) in [
        (
            &[][..],
            "AZURE_FOUNDRY_API_KEY has a character it may not contain",
        ),
        (&["--env-checked"][..], "cloud backends are single-slot"),
    ] {
        let (status, _, stderr, _) = render_envoy_with_args(args, vars);
        assert!(!status.success(), "multi-slot Foundry key should fail");
        assert!(stderr.contains(expected), "unexpected stderr: {stderr}");
        assert!(!stderr.contains("key-one"), "key leaked: {stderr}");
    }
}

#[test]
fn direct_empty_slot_fails_fast_without_printing_key_material() {
    let (status, _, stderr, _) = render_envoy([("OPENAI_API_KEY", "sk-a;;sk-b")]);
    assert!(!status.success(), "empty direct slot should fail");
    assert!(stderr.contains("empty slot"), "unexpected stderr: {stderr}");
    assert!(!stderr.contains("sk-a"));
    assert!(!stderr.contains("sk-b"));
}

#[test]
fn cloud_backend_multikey_fails_fast() {
    let vars = [
        ("ANTHROPIC_UPSTREAM", "bedrock"),
        ("BEDROCK_REGION", "us-west-2"),
        ("BEDROCK_API_KEY", "bedrock-a;bedrock-b"),
    ];
    for (args, expected) in [
        (
            &[][..],
            "BEDROCK_API_KEY has a character it may not contain",
        ),
        (&["--env-checked"][..], "BEDROCK_API_KEY cannot contain ';'"),
    ] {
        let (status, _, stderr, _) = render_envoy_with_args(args, vars);
        assert!(!status.success(), "cloud backend multikey should fail");
        assert!(stderr.contains(expected), "unexpected stderr: {stderr}");
        assert!(!stderr.contains("bedrock-a"));
        assert!(!stderr.contains("bedrock-b"));
    }
}

#[test]
fn cloud_requires_node_secret_for_slot_derivation() {
    let (status, _, stderr, _) = render_envoy([
        ("GM_NODE_SECRET", ""),
        ("OPENAI_UPSTREAM", "azure"),
        (
            "AZURE_OPENAI_ENDPOINT",
            "https://gm-resource.openai.azure.com/",
        ),
        ("AZURE_OPENAI_API_KEY", "azure-key"),
    ]);
    assert!(!status.success(), "cloud slots need a node secret");
    assert!(stderr.contains("GM_NODE_SECRET must be set"), "{stderr}");
}

#[test]
fn azure_host_allowlist_rejects_bad_suffix() {
    let (status, _, stderr, _) = render_envoy([
        ("OPENAI_UPSTREAM", "azure"),
        ("AZURE_OPENAI_ENDPOINT", "https://api.evil.example"),
        ("AZURE_OPENAI_API_KEY", "azure-key"),
    ]);
    assert!(!status.success(), "bad Azure host should fail");
    assert!(
        stderr.contains("Azure OpenAI host 'api.evil.example' is not in the allowed suffix set"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn bedrock_region_validation_rejects_unqualified_region() {
    let (status, _, stderr, _) = render_envoy([
        ("ANTHROPIC_UPSTREAM", "bedrock"),
        ("BEDROCK_REGION", "us-west-2"),
        ("BEDROCK_API_KEY", "bedrock-key"),
    ]);
    assert!(!status.success(), "bad Bedrock region should fail");
    assert!(
        stderr.contains("Bedrock Mantle Messages is qualified only in us-east-1"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn azure_endpoint_suffixes_keep_their_original_tls_pins() {
    for endpoint in [
        "https://gm-resource.openai.azure.com/",
        "https://gm-resource.services.ai.azure.com/",
        "https://gm-resource.cognitiveservices.azure.com/openai",
    ] {
        let (status, _, stderr, rendered) = render_envoy([
            ("OPENAI_UPSTREAM", "azure"),
            ("AZURE_OPENAI_ENDPOINT", endpoint),
            ("AZURE_OPENAI_API_KEY", "azure-key"),
        ]);
        assert!(status.success(), "render failed: {stderr}");
        let host = reqwest::Url::parse(endpoint)
            .expect("endpoint")
            .host_str()
            .expect("host")
            .to_owned();
        assert_tls(&config(&rendered), "openai", &host);
    }
}

#[test]
fn deepinfra_keeps_http1_and_its_native_path_rewrite() {
    let (status, _, stderr, rendered) = render_envoy([("DEEPINFRA_API_KEY", "direct-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    let protocol = &cluster(&parsed, "deepinfra")["typed_extension_protocol_options"]
        ["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"]["explicit_http_config"];
    assert_eq!(protocol, &json!({"http_protocol_options": {}}));
    assert_eq!(
        route(&parsed, "deepinfra", "/v1/chat/completions")["route"]["regex_rewrite"]
            ["substitution"],
        r"/v1/openai/\1"
    );
}

#[test]
fn deepinfra_video_routes_precede_the_openai_rewrite_catch_all() {
    let (status, _, stderr, rendered) = render_envoy([("DEEPINFRA_API_KEY", "di-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    let routes = ingress(&parsed)["route_config"]["virtual_hosts"][0]["routes"]
        .as_array()
        .expect("routes");
    let catch_all = routes
        .iter()
        .position(|route| {
            route["match"]["prefix"] == "/" && route["route"].get("regex_rewrite").is_some()
        })
        .expect("OpenAI rewrite catch-all");
    for path in [
        "/v1/videos",
        "/v1/videos/video-id",
        "/v1/videos/video-id/content?variant=video",
    ] {
        let selected = route(&parsed, "deepinfra", path);
        let selected_index = routes
            .iter()
            .position(|candidate| std::ptr::eq(candidate, selected))
            .expect("selected route index");
        assert!(selected_index < catch_all, "{path} follows the catch-all");
        assert_eq!(selected["route"]["cluster"], "deepinfra", "{path}");
        assert_eq!(
            selected["route"]["host_rewrite_literal"], "api.deepinfra.com",
            "{path}"
        );
        assert_eq!(selected["route"]["timeout"], "1800s", "{path}");
        assert!(selected["route"].get("retry_policy").is_none(), "{path}");
        assert!(selected["route"].get("regex_rewrite").is_none(), "{path}");
        assert!(selected["route"].get("prefix_rewrite").is_none(), "{path}");
    }

    let models = route(&parsed, "deepinfra", "/v1/models");
    assert_eq!(
        models["route"]["regex_rewrite"]["substitution"],
        r"/v1/openai/\1"
    );
}

#[test]
fn access_log_uses_only_authenticated_sanitized_correlation_metadata() {
    let rendered = cloud_config("openai");
    let parsed = config(&rendered);
    let fields = ingress(&parsed)["access_log"][0]["typed_config"]["log_format"]["json_format"]
        .as_object()
        .expect("structured access log");
    for name in ["request_id", "product", "provider", "authenticated"] {
        assert_eq!(
            fields[name],
            format!("%DYNAMIC_METADATA(gm.access_log:{name})%")
        );
    }
    for name in [
        "protocol",
        "response_code",
        "response_flags",
        "response_code_details",
        "connection_termination_details",
        "downstream_connection_id",
        "downstream_detected_close_type",
        "downstream_local_close_reason",
        "upstream_transport_failure_reason",
        "upstream_cluster",
        "upstream_connection_id",
        "upstream_connection_ids_attempted",
        "upstream_detected_close_type",
        "upstream_local_close_reason",
        "duration_ms",
        "bytes_received",
        "bytes_sent",
        "stream_id",
        "timestamp",
    ] {
        assert!(
            fields.contains_key(name),
            "missing termination field {name}"
        );
    }
    assert_eq!(fields.len(), 23);
    let lua = run_request(
        &rendered,
        &[
            (":path", "/v1/chat/completions?private"),
            ("x-gm-provider", "openai"),
            ("x-gm-node-key", "wrong-secret"),
            ("x-gm-request-id", "untrusted-id"),
            ("authorization", "caller-secret"),
        ],
        &[],
    );
    lua.load("assert(response_status == '401'); assert(next(output_metadata) == nil)")
        .exec()
        .expect("unauthenticated values stay out of logs");
}

#[test]
fn deepinfra_native_inference_preserves_path_and_disables_replay() {
    let (status, _, stderr, rendered) = render_envoy([("DEEPINFRA_API_KEY", "direct-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    let path = "/v1/inference/black-forest-labs/FLUX-2-klein-4b";
    let selected = route(&parsed, "deepinfra", path);
    assert_eq!(selected["route"]["cluster"], "deepinfra");
    assert_eq!(
        selected["route"]["host_rewrite_literal"],
        "api.deepinfra.com"
    );
    for field in [
        "regex_rewrite",
        "prefix_rewrite",
        "retry_policy",
        "hedge_policy",
    ] {
        assert!(selected["route"].get(field).is_none(), "unexpected {field}");
    }
    assert!(ingress(&parsed)["route_config"]["virtual_hosts"][0]
        .get("retry_policy")
        .is_none());
    assert_tls(&parsed, "deepinfra", "api.deepinfra.com");
    let slot =
        gm_miner_cli::slots::derive_slot_id("deepinfra", "direct-key", "test-node-secret-0001")
            .expect("DeepInfra slot");
    for (node_key, expected_status) in [("test-node-secret-0001", None), ("wrong", Some("401"))] {
        let lua = run_request(
            &rendered,
            &[
                (":path", path),
                ("x-gm-provider", "deepinfra"),
                ("x-gm-node-key", node_key),
                ("x-gm-upstream-slot", &slot),
                ("authorization", "Bearer caller-key"),
                ("x-envoy-retry-on", "5xx"),
                ("x-envoy-retry-grpc-on", "unavailable"),
                ("x-envoy-max-retries", "4"),
                ("x-envoy-hedge-on-per-try-timeout", "true"),
            ],
            &[("GM_DEEPINFRA_KEY_SLOT_1", "direct-key")],
        );
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status")
                .as_deref(),
            expected_status
        );
        if expected_status.is_none() {
            let headers = lua
                .globals()
                .get::<mlua::Table>("input_headers")
                .expect("headers");
            assert_eq!(headers.get::<String>(":path").expect("path"), path);
            assert_eq!(
                headers.get::<String>("authorization").expect("auth"),
                "Bearer direct-key"
            );
            for name in [
                "x-envoy-retry-on",
                "x-envoy-retry-grpc-on",
                "x-envoy-max-retries",
                "x-envoy-hedge-on-per-try-timeout",
            ] {
                assert!(
                    headers
                        .get::<Option<String>>(name)
                        .expect("header")
                        .is_none(),
                    "{name}"
                );
            }
        }
    }
}

#[test]
fn deepinfra_video_posts_strip_retry_headers() {
    let (status, _, stderr, rendered) = render_envoy([("DEEPINFRA_API_KEY", "di-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let parsed = config(&rendered);
    let retry_headers = [
        "x-envoy-retry-on",
        "x-envoy-retry-grpc-on",
        "x-envoy-max-retries",
        "x-envoy-hedge-on-per-try-timeout",
    ];
    let slot = gm_miner_cli::slots::derive_slot_id("deepinfra", "di-key", "test-node-secret-0001")
        .expect("video provider slot");
    for path in [
        "/v1/videos?client=test",
        "/v1/videos/?client=test",
        "/v1/videos/video-id/remix?client=test",
    ] {
        let selected = route(&parsed, "deepinfra", path);
        assert_eq!(selected["route"]["cluster"], "deepinfra", "{path}");
        let lua = run_request(
            &rendered,
            &[
                (":method", "POST"),
                (":path", path),
                ("x-gm-provider", "deepinfra"),
                ("x-gm-node-key", "test-node-secret-0001"),
                ("x-gm-upstream-slot", &slot),
                ("x-envoy-retry-on", "5xx"),
                ("x-envoy-retry-grpc-on", "unavailable"),
                ("x-envoy-max-retries", "4"),
                ("x-envoy-hedge-on-per-try-timeout", "true"),
            ],
            &[("GM_DEEPINFRA_KEY_SLOT_1", "di-key")],
        );
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status"),
            None,
            "{path} request should reach its route"
        );
        let headers = lua
            .globals()
            .get::<mlua::Table>("input_headers")
            .expect("headers");
        for name in retry_headers {
            assert!(
                headers
                    .get::<Option<String>>(name)
                    .expect("retry header")
                    .is_none(),
                "{path} retained {name}"
            );
        }
    }
}

#[test]
fn gemini_requests_never_pass_caller_retry_headers() {
    let (status, _, stderr, rendered) = render_envoy([("GOOGLE_API_KEY", "google-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let slot = gm_miner_cli::slots::derive_slot_id("gemini", "google-key", "test-node-secret-0001")
        .expect("Gemini slot");
    for (method, path) in [
        (
            "POST",
            "/v1beta/models/gemini-3.1-flash-image:generateContent",
        ),
        (
            "POST",
            "/v1beta/models/gemini-3.6-flash:streamGenerateContent?alt=sse",
        ),
        ("POST", "/v1beta/openai/chat/completions"),
        ("GET", "/v1beta/models"),
    ] {
        let lua = run_request(
            &rendered,
            &[
                (":method", method),
                (":path", path),
                ("x-gm-provider", "gemini"),
                ("x-gm-node-key", "test-node-secret-0001"),
                ("x-gm-upstream-slot", &slot),
                ("x-envoy-retry-on", "5xx"),
                ("x-envoy-max-retries", "4"),
            ],
            &[("GM_GEMINI_KEY_SLOT_1", "google-key")],
        );
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status"),
            None,
            "{method} {path} should reach its route"
        );
        let headers = lua
            .globals()
            .get::<mlua::Table>("input_headers")
            .expect("headers");
        for name in ["x-envoy-retry-on", "x-envoy-max-retries"] {
            assert!(
                headers
                    .get::<Option<String>>(name)
                    .expect("retry header")
                    .is_none(),
                "{method} {path} retained {name}"
            );
        }
    }
}

#[test]
fn deepinfra_video_requests_use_the_pinned_account_for_create_poll_and_content() {
    let (status, _, stderr, rendered) =
        render_envoy([("DEEPINFRA_API_KEY", "first-key;second-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let slot =
        gm_miner_cli::slots::derive_slot_id("deepinfra", "second-key", "test-node-secret-0001")
            .expect("second account slot");
    for (method, path) in [
        ("POST", "/v1/videos"),
        ("GET", "/v1/videos/video-id"),
        ("GET", "/v1/videos/video-id/content?variant=video"),
    ] {
        let lua = run_request(
            &rendered,
            &[
                (":method", method),
                (":path", path),
                ("x-gm-provider", "deepinfra"),
                ("x-gm-node-key", "test-node-secret-0001"),
                ("x-gm-upstream-slot", &slot),
                ("authorization", "Bearer caller-key"),
                ("x-gm-upstream-model", "unused-selector"),
            ],
            &[
                ("GM_DEEPINFRA_KEY_SLOT_1", "first-key"),
                ("GM_DEEPINFRA_KEY_SLOT_2", "second-key"),
            ],
        );
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status"),
            None
        );
        let headers = lua
            .globals()
            .get::<mlua::Table>("input_headers")
            .expect("headers");
        assert_eq!(
            headers.get::<String>("authorization").expect("auth"),
            "Bearer second-key"
        );
        for name in ["x-gm-node-key", "x-gm-upstream-slot", "x-gm-upstream-model"] {
            assert_eq!(
                headers.get::<Option<String>>(name).expect("header"),
                None,
                "{name}"
            );
        }
    }
}

#[test]
fn deepinfra_video_requests_reject_unknown_or_unavailable_pinned_slots() {
    let (status, _, stderr, rendered) =
        render_envoy([("DEEPINFRA_API_KEY", "first-key;second-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let missing_key_slot =
        gm_miner_cli::slots::derive_slot_id("deepinfra", "second-key", "test-node-secret-0001")
            .expect("second account slot");
    for slot in ["unknown-slot", &missing_key_slot] {
        for (method, path) in [
            ("POST", "/v1/videos"),
            ("GET", "/v1/videos/video-id"),
            ("GET", "/v1/videos/video-id/content?variant=video"),
        ] {
            assert_video_slot_unavailable(&rendered, method, path, slot);
        }
    }
}

fn assert_video_slot_unavailable(rendered: &str, method: &str, path: &str, slot: &str) {
    let lua = run_request(
        rendered,
        &[
            (":method", method),
            (":path", path),
            ("x-gm-provider", "deepinfra"),
            ("x-gm-node-key", "test-node-secret-0001"),
            ("x-gm-upstream-slot", slot),
        ],
        &[("GM_DEEPINFRA_KEY_SLOT_1", "first-key")],
    );
    assert_eq!(
        lua.globals()
            .get::<Option<String>>("response_status")
            .expect("status")
            .as_deref(),
        Some("421"),
        "{method} {path} must not select the default slot"
    );
    let body: Value = serde_json::from_str(
        &lua.globals()
            .get::<String>("response_body_text")
            .expect("response body"),
    )
    .expect("JSON error");
    assert_eq!(body["error"]["type"], "gm_slot_unavailable");
}

/// The route Envoy selects for a request: the first whose path and every
/// header matcher (`exact`, or `suffix` with optional `ignore_case`) match.
fn matching_route<'a>(config: &'a Value, path: &str, headers: &[(String, String)]) -> &'a Value {
    let bare = path.split('?').next().expect("path");
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    ingress(config)["route_config"]["virtual_hosts"][0]["routes"]
        .as_array()
        .expect("routes")
        .iter()
        .find(|route| {
            let target = &route["match"];
            let path_matches = target["path"].as_str() == Some(bare)
                || target["prefix"]
                    .as_str()
                    .is_some_and(|prefix| bare.starts_with(prefix))
                || target["safe_regex"]["regex"]
                    .as_str()
                    .is_some_and(|pattern| {
                        regex::Regex::new(pattern)
                            .expect("route regex")
                            .is_match(bare)
                    });
            path_matches
                && target["headers"].as_array().is_none_or(|matchers| {
                    matchers.iter().all(|matcher| {
                        let name = matcher["name"].as_str().expect("header name");
                        let rule = &matcher["string_match"];
                        let Some(value) = header(name) else {
                            return false;
                        };
                        if let Some(exact) = rule["exact"].as_str() {
                            return value == exact;
                        }
                        let suffix = rule["suffix"].as_str().expect("suffix or exact matcher");
                        if rule["ignore_case"] == true {
                            value
                                .to_ascii_lowercase()
                                .ends_with(&suffix.to_ascii_lowercase())
                        } else {
                            value.ends_with(suffix)
                        }
                    })
                })
        })
        .expect("matching route")
}

struct Forwarded {
    status: Option<String>,
    cluster: String,
    retry_policy: Value,
    headers: Vec<(String, String)>,
}

/// Run the data-plane Lua on a request, select its route from the headers
/// Lua leaves, and apply that route's header removals: what leaves Envoy.
fn forward_chutes(rendered: &str, path: &str, extra: &[(&str, &str)]) -> Forwarded {
    forward_chutes_with(
        rendered,
        path,
        extra,
        &[
            ("CHUTES_API_KEY", "chutes-key"),
            ("GM_CHUTES_KEY_SLOT_1", "chutes-key"),
        ],
    )
}

fn forward_chutes_with(
    rendered: &str,
    path: &str,
    extra: &[(&str, &str)],
    env: &[(&str, &str)],
) -> Forwarded {
    let mut input = vec![
        (":path", path),
        ("x-gm-provider", "chutes"),
        ("x-gm-node-key", "test-node-secret-0001"),
        ("x-gm-request-id", "request-123"),
        ("authorization", "caller-secret"),
    ];
    input.extend_from_slice(extra);
    let lua = run_request(rendered, &input, env);
    let status = lua
        .globals()
        .get::<Option<String>>("response_status")
        .expect("status");
    if status.is_some() {
        return Forwarded {
            status,
            cluster: String::new(),
            retry_policy: Value::Null,
            headers: Vec::new(),
        };
    }
    // Envoy matches a repeated header on its values joined with a comma.
    let mut headers = lua
        .globals()
        .get::<mlua::Table>("input_headers")
        .expect("headers")
        .pairs::<String, mlua::Value>()
        .map(|pair| {
            let (name, value) = pair.expect("header");
            let value = match value {
                mlua::Value::Table(values) => values
                    .sequence_values::<String>()
                    .map(|value| value.expect("header value"))
                    .collect::<Vec<_>>()
                    .join(","),
                other => other.to_string().expect("header value"),
            };
            (name, value)
        })
        .collect::<Vec<_>>();
    let parsed = config(rendered);
    let selected = matching_route(&parsed, path, &headers);
    assert!(selected["route"].get("hedge_policy").is_none());
    let removed = selected["request_headers_to_remove"]
        .as_array()
        .expect("removed headers");
    headers.retain(|(name, _)| !removed.contains(&json!(name)));
    Forwarded {
        status,
        retry_policy: selected["route"]["retry_policy"].clone(),
        cluster: selected["route"]["cluster"]
            .as_str()
            .expect("cluster")
            .to_owned(),
        headers,
    }
}

#[test]
fn chutes_retries_follow_the_selected_route() {
    let rendered = chutes_config();
    let tee = ("x-gm-upstream-model", "zai-org/GLM-5.2-TEE");
    let other = ("x-gm-upstream-model", "deepseek-ai/DeepSeek-V4");
    let ordinary = ("x-gm-ordinary", "1");
    let post = (":method", "POST");
    let get = (":method", "GET");
    let chat = "/v1/chat/completions";
    let models = "/v1/models";
    let direct = json!({"retry_on": "connect-failure,refused-stream", "num_retries": 1});
    let probe = json!({"retry_on": "reset,connect-failure,refused-stream,5xx", "num_retries": 1});
    for (path, headers, cluster, policy) in [
        (chat, vec![post, tee, ordinary], "chutes", &direct),
        (chat, vec![post, other], "chutes", &direct),
        (chat, vec![post, tee], "chutes_verify_proxy", &Value::Null),
        (models, vec![get, tee, ordinary], "chutes", &direct),
        (models, vec![get, tee], "chutes_verify_proxy", &Value::Null),
        (models, vec![get], "chutes", &probe),
        (models, vec![get, other], "chutes", &probe),
        (models, vec![post], "chutes", &direct),
        (chat, vec![get, other], "chutes", &direct),
    ] {
        let forwarded = forward_chutes(&rendered, path, &headers);
        assert_eq!(forwarded.status, None, "{path} {headers:?}");
        assert_eq!(forwarded.cluster, cluster, "{path} {headers:?}");
        assert_eq!(&forwarded.retry_policy, policy, "{path} {headers:?}");
    }
}

fn chutes_config() -> String {
    let (status, _, stderr, rendered) = render_envoy([("CHUTES_API_KEY", "chutes-key")]);
    assert!(status.success(), "render failed: {stderr}");
    rendered
}

fn forwarded_header<'a>(forwarded: &'a Forwarded, name: &str) -> Option<&'a str> {
    forwarded
        .headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

#[test]
fn chutes_tee_selectors_reach_the_verification_proxy_with_the_selector_and_key() {
    let rendered = chutes_config();
    for (path, selector) in [
        ("/v1/chat/completions", "zai-org/GLM-5.2-TEE"),
        ("/v1/chat/completions", "zai-org/glm-5.2-tee"),
        ("/v1/chat/completions", "unknown/Model-TEE"),
        ("/v1/models", "zai-org/GLM-5.2-TEE"),
        ("/v1/completions", "zai-org/GLM-5.2-TEE"),
    ] {
        for extra in [
            vec![],
            vec![("x-gm-ordinary", "0")],
            vec![("x-gm-ordinary", "true")],
        ] {
            let mut headers = vec![("x-gm-upstream-model", selector)];
            headers.extend(extra);
            let forwarded = forward_chutes(&rendered, path, &headers);
            assert_eq!(forwarded.status, None);
            assert_eq!(
                forwarded.cluster, "chutes_verify_proxy",
                "{path} {selector}"
            );
            assert_eq!(
                forwarded_header(&forwarded, "x-gm-upstream-model"),
                Some(selector)
            );
            assert_eq!(
                forwarded_header(&forwarded, "authorization"),
                Some("Bearer chutes-key")
            );
            for (name, _) in &forwarded.headers {
                assert!(
                    !name.starts_with("x-gm-") || name == "x-gm-upstream-model",
                    "{name} reached the proxy"
                );
            }
        }
    }
    let parsed = config(&rendered);
    let proxy = cluster(&parsed, "chutes_verify_proxy");
    assert_eq!(
        proxy["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
            ["socket_address"],
        json!({"address": "127.0.0.1", "port_value": 8083})
    );
}

#[test]
fn chutes_other_selectors_go_direct_without_gm_headers() {
    let rendered = chutes_config();
    for (path, selector) in [
        ("/v1/chat/completions", Some("zai-org/GLM-5.2")),
        ("/v1/chat/completions", Some("zai-org/GLM-5.2-TEE-mirror")),
        ("/v1/models", None),
        ("/v1/models", Some("zai-org/GLM-5.2")),
    ] {
        let mut headers = vec![("x-gm-ordinary", "1")];
        if let Some(selector) = selector {
            headers.push(("x-gm-upstream-model", selector));
        }
        let forwarded = forward_chutes(&rendered, path, &headers);
        assert_eq!(forwarded.status, None, "{path} {selector:?}");
        assert_eq!(forwarded.cluster, "chutes", "{path} {selector:?}");
        for (name, _) in &forwarded.headers {
            assert!(!name.starts_with("x-gm-"), "{name} left for Chutes");
        }
        assert_eq!(
            forwarded_header(&forwarded, "authorization"),
            Some("Bearer chutes-key")
        );
    }
    assert_tls(&config(&rendered), "chutes", "llm.chutes.ai");
}

#[test]
fn chutes_ordinary_tee_selectors_go_direct_without_gm_headers() {
    let rendered = chutes_config();
    for selector in ["zai-org/GLM-5.2-TEE", "moonshotai/kimi-k3-tee"] {
        let forwarded = forward_chutes(
            &rendered,
            "/v1/chat/completions",
            &[("x-gm-upstream-model", selector), ("x-gm-ordinary", "1")],
        );
        assert_eq!(forwarded.status, None);
        assert_eq!(forwarded.cluster, "chutes", "{selector}");
        for (name, _) in &forwarded.headers {
            assert!(!name.starts_with("x-gm-"), "{name} left for Chutes");
        }
        assert_eq!(
            forwarded_header(&forwarded, "authorization"),
            Some("Bearer chutes-key")
        );
    }
}

#[test]
fn chutes_chat_without_a_selector_is_refused() {
    let rendered = chutes_config();
    let forwarded = forward_chutes(&rendered, "/v1/chat/completions?x=1", &[]);
    assert_eq!(forwarded.status.as_deref(), Some("400"));
}

#[test]
fn chutes_selector_must_be_one_value() {
    let rendered = chutes_config();
    let tee = "zai-org/GLM-5.2-TEE";
    let open = "zai-org/GLM-5.2";
    let joined = format!("{tee}, {open}");
    let joined_reversed = format!("{open},{tee}");
    for headers in [
        vec![("x-gm-upstream-model", tee), ("x-gm-upstream-model", open)],
        vec![("x-gm-upstream-model", open), ("x-gm-upstream-model", tee)],
        vec![("x-gm-upstream-model", tee), ("X-GM-Upstream-Model", tee)],
        vec![("x-gm-upstream-model", joined.as_str())],
        vec![("x-gm-upstream-model", joined_reversed.as_str())],
    ] {
        for path in ["/v1/chat/completions", "/v1/models"] {
            let forwarded = forward_chutes(&rendered, path, &headers);
            assert_eq!(
                forwarded.status.as_deref(),
                Some("400"),
                "{path} {headers:?}"
            );
        }
    }
}

#[test]
fn chutes_header_names_match_in_any_case() {
    let rendered = chutes_config();
    let forwarded = forward_chutes(
        &rendered,
        "/v1/chat/completions",
        &[("X-GM-Upstream-Model", "zai-org/GLM-5.2-TEE")],
    );
    assert_eq!(forwarded.cluster, "chutes_verify_proxy");
    assert_eq!(
        forwarded_header(&forwarded, "x-gm-upstream-model"),
        Some("zai-org/GLM-5.2-TEE")
    );
}

#[test]
fn chutes_requests_other_than_the_model_list_need_a_selector() {
    let rendered = chutes_config();
    for path in [
        "/v1/chat/completions",
        "/v1/chat/completions/",
        "/v1//chat/completions",
        "/V1/chat/completions",
        "/v1/completions",
        "/",
    ] {
        let forwarded = forward_chutes(&rendered, path, &[]);
        assert_eq!(forwarded.status.as_deref(), Some("400"), "{path}");
    }
}

#[test]
fn chutes_tee_without_a_verifier_is_unavailable_never_direct() {
    let rendered = chutes_config();
    for extra in [
        vec![("x-gm-upstream-model", "zai-org/GLM-5.2-TEE")],
        vec![
            ("x-gm-upstream-model", "zai-org/GLM-5.2-TEE"),
            ("x-gm-upstream-slot", "slot-1"),
        ],
    ] {
        for env in [vec![], vec![("GM_CHUTES_KEY_SLOT_1", "chutes-key")]] {
            let forwarded = forward_chutes_with(&rendered, "/v1/chat/completions", &extra, &env);
            assert_eq!(
                forwarded.status.as_deref(),
                Some("503"),
                "{extra:?} {env:?}"
            );
        }
    }
    let direct = forward_chutes_with(
        &rendered,
        "/v1/chat/completions",
        &[("x-gm-upstream-model", "zai-org/GLM-5.2")],
        &[("GM_CHUTES_KEY_SLOT_1", "chutes-key")],
    );
    assert_eq!(direct.cluster, "chutes");
}

#[test]
fn chutes_only_a_single_ordinary_marker_of_exactly_one_goes_direct() {
    let rendered = chutes_config();
    let tee = ("x-gm-upstream-model", "zai-org/GLM-5.2-TEE");
    let mixed_case = forward_chutes(
        &rendered,
        "/v1/chat/completions",
        &[
            ("X-GM-Upstream-Model", "zai-org/GLM-5.2-TEE"),
            ("X-Gm-Ordinary", "1"),
        ],
    );
    assert_eq!(mixed_case.cluster, "chutes");
    assert!(forwarded_header(&mixed_case, "x-gm-ordinary").is_none());
    for markers in [
        vec![("x-gm-ordinary", "1"), ("x-gm-ordinary", "1")],
        vec![("x-gm-ordinary", "1"), ("x-gm-ordinary", "0")],
        vec![("x-gm-ordinary", "0"), ("X-GM-Ordinary", "1")],
        vec![("x-gm-ordinary", "1, 0")],
        vec![("x-gm-ordinary", " 1")],
    ] {
        let mut headers = vec![tee];
        headers.extend(markers.iter().copied());
        let forwarded = forward_chutes(&rendered, "/v1/chat/completions", &headers);
        assert_eq!(forwarded.cluster, "chutes_verify_proxy", "{markers:?}");
        assert!(forwarded_header(&forwarded, "x-gm-ordinary").is_none());
    }
}

#[test]
fn the_ordinary_marker_is_stripped_from_other_providers() {
    let (status, _, stderr, rendered) = render_envoy([("ZAI_API_KEY", "zai-key")]);
    assert!(status.success(), "render failed: {stderr}");
    let lua = run_request(
        &rendered,
        &[
            (":path", "/v1/chat/completions"),
            ("x-gm-provider", "zai"),
            ("x-gm-node-key", "test-node-secret-0001"),
            ("x-gm-ordinary", "1"),
        ],
        &[("GM_ZAI_KEY_SLOT_1", "zai-key")],
    );
    assert_eq!(
        lua.globals()
            .get::<Option<String>>("response_status")
            .expect("status"),
        None
    );
    let headers = lua
        .globals()
        .get::<mlua::Table>("input_headers")
        .expect("headers");
    assert_eq!(
        headers
            .get::<Option<String>>("x-gm-ordinary")
            .expect("marker"),
        None
    );
    assert_eq!(
        route(&config(&rendered), "zai", "/v1/chat/completions")["route"]["cluster"],
        "zai"
    );
}

#[test]
fn chutes_empty_selector_is_refused() {
    let rendered = chutes_config();
    for selector in ["", " ", "\t"] {
        for path in ["/v1/chat/completions", "/v1/models"] {
            let forwarded = forward_chutes(&rendered, path, &[("x-gm-upstream-model", selector)]);
            assert_eq!(
                forwarded.status.as_deref(),
                Some("400"),
                "{path} {selector:?}"
            );
        }
    }
}

#[test]
fn chutes_tee_with_an_empty_key_is_unavailable() {
    let rendered = chutes_config();
    let forwarded = forward_chutes_with(
        &rendered,
        "/v1/chat/completions",
        &[("x-gm-upstream-model", "zai-org/GLM-5.2-TEE")],
        &[
            ("CHUTES_API_KEY", ""),
            ("GM_CHUTES_KEY_SLOT_1", "chutes-key"),
        ],
    );
    assert_eq!(forwarded.status.as_deref(), Some("503"));
}

fn has_flag(filter: &Value, flag: &str) -> bool {
    filter["response_flag_filter"]["flags"]
        .as_array()
        .is_some_and(|flags| flags.iter().any(|f| f == flag))
        || filter["and_filter"]["filters"]
            .as_array()
            .is_some_and(|filters| filters.iter().any(|f| has_flag(f, flag)))
}

#[test]
fn circuit_breaker_overflow_answers_json_429() {
    let parsed = config(&chutes_config());
    let mapper = ingress(&parsed)["local_reply_config"]["mappers"]
        .as_array()
        .expect("mappers")
        .iter()
        .find(|mapper| has_flag(&mapper["filter"], "UO"))
        .expect("overflow mapper");
    assert_eq!(mapper["status_code"], 429);
    assert_eq!(
        mapper["body_format_override"]["json_format"]["error"],
        "miner saturated: concurrent request limit reached"
    );
}

#[test]
fn an_unreachable_chutes_verifier_answers_503() {
    let rendered = chutes_config();
    let lua = run_request(
        &rendered,
        &[
            (":path", "/v1/chat/completions"),
            ("x-gm-provider", "chutes"),
            ("x-gm-node-key", "test-node-secret-0001"),
            ("x-gm-upstream-model", "zai-org/GLM-5.2-TEE"),
        ],
        &[
            ("CHUTES_API_KEY", "chutes-key"),
            ("GM_CHUTES_KEY_SLOT_1", "chutes-key"),
        ],
    );
    let marked = lua
        .globals()
        .get::<mlua::Table>("route_metadata")
        .expect("route metadata")
        .get::<Option<bool>>("chutes_verifier")
        .expect("marker");
    assert_eq!(marked, Some(true));

    let parsed = config(&rendered);
    let mappers = ingress(&parsed)["local_reply_config"]["mappers"]
        .as_array()
        .expect("mappers");
    let first_failure_mapper = mappers
        .iter()
        .find(|mapper| has_flag(&mapper["filter"], "UF"))
        .expect("connection-failure mapper");
    assert_eq!(first_failure_mapper["status_code"], 503);
    let filters = first_failure_mapper["filter"]["and_filter"]["filters"]
        .as_array()
        .expect("verifier mapper conditions");
    assert!(filters.iter().any(|filter| {
        filter["metadata_filter"]["matcher"]["filter"] == "gm.route"
            && filter["metadata_filter"]["matcher"]["path"][0]["key"] == "chutes_verifier"
    }));

    let direct = run_request(
        &rendered,
        &[
            (":path", "/v1/chat/completions"),
            ("x-gm-provider", "chutes"),
            ("x-gm-node-key", "test-node-secret-0001"),
            ("x-gm-upstream-model", "zai-org/GLM-5.2"),
        ],
        &[("GM_CHUTES_KEY_SLOT_1", "chutes-key")],
    );
    assert!(direct
        .globals()
        .get::<mlua::Table>("route_metadata")
        .expect("route metadata")
        .get::<Option<bool>>("chutes_verifier")
        .expect("marker")
        .is_none());
}

#[test]
fn ordinary_requests_are_not_marked_for_the_verifier() {
    let rendered = chutes_config();
    let lua = run_request(
        &rendered,
        &[
            (":path", "/v1/chat/completions"),
            ("x-gm-provider", "chutes"),
            ("x-gm-node-key", "test-node-secret-0001"),
            ("x-gm-upstream-model", "zai-org/GLM-5.2-TEE"),
            ("x-gm-ordinary", "1"),
        ],
        &[
            ("CHUTES_API_KEY", "chutes-key"),
            ("GM_CHUTES_KEY_SLOT_1", "chutes-key"),
        ],
    );
    assert!(lua
        .globals()
        .get::<mlua::Table>("route_metadata")
        .expect("route metadata")
        .get::<Option<bool>>("chutes_verifier")
        .expect("marker")
        .is_none());
}

fn direct_openai_request(rendered: &str, path: &str, extra: &[(&str, &str)]) -> Lua {
    let slot = gm_miner_cli::slots::derive_slot_id("openai", "key-one", "test-node-secret-0001")
        .expect("slot");
    let mut headers = vec![
        (":path", path),
        (":method", "POST"),
        ("x-gm-provider", "openai"),
        ("x-gm-node-key", "test-node-secret-0001"),
        ("x-gm-upstream-slot", slot.as_str()),
    ];
    headers.extend_from_slice(extra);
    run_request(rendered, &headers, &[("GM_OPENAI_KEY_SLOT_1", "key-one")])
}

#[test]
fn upstreams_receive_only_the_headers_providers_need() {
    let (status, _, stderr, rendered) = render_envoy([("OPENAI_API_KEY", "key-one")]);
    assert!(status.success(), "render failed: {stderr}");
    let lua = direct_openai_request(
        &rendered,
        "/v1/messages",
        &[
            ("content-type", "application/json"),
            ("accept", "text/event-stream"),
            ("accept-encoding", "gzip"),
            ("user-agent", "gateway"),
            ("anthropic-version", "2023-06-01"),
            ("anthropic-beta", "one"),
            ("anthropic-beta", "two"),
            ("traceparent", "00-0-0-00"),
            ("cookie", "session=1"),
            ("openai-organization", "org"),
            ("x-forwarded-for", "10.0.0.1"),
            ("x-forwarded-proto", "https"),
            ("x-envoy-external-address", "10.0.0.1"),
            ("x-request-id", "envoy-generated"),
            ("x-envoy-original-path", "/elsewhere"),
            ("x-amzn-trace-id", "trace"),
        ],
    );
    lua.load(
        r#"
        assert(response_status == nil)
        local expected = {
          [":path"] = true, [":method"] = true, ["x-gm-provider"] = true,
          ["content-type"] = true, ["accept"] = true, ["accept-encoding"] = true,
          ["user-agent"] = true, ["anthropic-version"] = true,
          ["anthropic-beta"] = true, ["traceparent"] = true,
          ["x-forwarded-proto"] = true, ["authorization"] = true,
        }
        for name in pairs(input_headers) do
          assert(expected[name], "forwarded unexpected header " .. name)
        end
        for name in pairs(expected) do
          assert(input_headers[name] ~= nil, "dropped required header " .. name)
        end
        assert(#input_headers["anthropic-beta"] == 2)
        assert(input_headers.authorization == "Bearer key-one")
    "#,
    )
    .exec()
    .expect("forwarded header set");
}

#[test]
fn paths_with_dot_or_empty_segments_or_encoded_separators_are_refused() {
    let (status, _, stderr, rendered) = render_envoy([("OPENAI_API_KEY", "key-one")]);
    assert!(status.success(), "render failed: {stderr}");
    for path in [
        "/v1/../admin",
        "/v1/..",
        "/v1/./inference/x",
        "/v1/.",
        "/../v1/messages",
        "/v1//messages",
        "//v1/messages",
        "/v1/%2e%2e/admin",
        "/v1/%2E./admin",
        "/v1/inference%2fx",
        "/v1/inference%2Fx",
        "/v1/inference%5cx",
        "/v1\\..\\admin",
        "v1/messages",
        "",
    ] {
        let lua = direct_openai_request(&rendered, path, &[]);
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status")
                .as_deref(),
            Some("400"),
            "{path:?} must be refused"
        );
        let body: String = lua.globals().get("response_body_text").expect("body");
        assert!(
            body.contains("unsupported request path"),
            "{path:?}: {body}"
        );
    }
}

#[test]
fn provider_paths_in_use_pass_the_path_check() {
    let (status, _, stderr, rendered) = render_envoy([("OPENAI_API_KEY", "key-one")]);
    assert!(status.success(), "render failed: {stderr}");
    for path in [
        "/v1/responses",
        "/v1/chat/completions?x=..&y=%2F//",
        "/v1/inference/black-forest-labs/FLUX.1-dev",
        "/v1/inference/zai-org/GLM-5.2",
        "/v1beta/models/gemini-3.1-pro:streamGenerateContent?alt=sse",
        "/v1/videos/video_abc.123",
        "/v2/query/video_generation/task-1",
        "/v1/models/..hidden.../x",
        "/v1/",
    ] {
        let lua = direct_openai_request(&rendered, path, &[]);
        assert_eq!(
            lua.globals()
                .get::<Option<String>>("response_status")
                .expect("status"),
            None,
            "{path:?} must be accepted"
        );
    }
}
