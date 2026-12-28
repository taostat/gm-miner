use std::fs::{self, Permissions};
use std::os::unix::fs::{symlink, PermissionsExt as _};
use tempfile::{tempdir, TempDir};

use super::*;

const NODE: &str = "redacted-node-value";
const KEY: &str = "redacted-first;redacted-second";
const GOOGLE: &str = "GOOGLE_API_KEY";
const TEMPLATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../image/envoy");

fn vars() -> Vec<(OsString, OsString)> {
    vec![
        ("GM_NETWORK".into(), "testnet".into()),
        (
            "GM_HIPPIUS_SECRET_NAMES".into(),
            format!("{NODE_SECRET},{GOOGLE}").into(),
        ),
    ]
}

fn mount(node: Option<&[u8]>, key: Option<&[u8]>) -> Result<TempDir> {
    let run = tempdir()?;
    let dir = run.path().join("secrets");
    fs::create_dir(&dir)?;
    for (name, value) in [(NODE_SECRET, node), (GOOGLE, key)] {
        if let Some(value) = value {
            let path = dir.join(name);
            fs::write(&path, value)?;
            fs::set_permissions(path, Permissions::from_mode(0o444))?;
        }
    }
    Ok(run)
}

fn refusal(run: &Path) -> String {
    let error =
        start(vars(), run, Path::new(TEMPLATES), Mode::Disabled).expect_err("serving disabled");
    let message = format!("{error:#}");
    assert!(!message.contains("redacted"), "{message}");
    message
}

#[test]
fn renders_direct_slots_in_memory_and_stops_before_transport() -> Result<()> {
    let run = mount(Some(NODE.as_bytes()), Some(KEY.as_bytes()))?;
    let names = [NODE_SECRET, GOOGLE];
    let dir = open_secrets(run.path(), &names)?;
    let (benchmark, _) = measured_inputs(vars())?;
    let base = assemble(
        &dir,
        &names,
        benchmark,
        Path::new(TEMPLATES),
        Mode::Disabled,
    )?;
    let config = envoy::configure(base, Mode::Disabled)?;
    check_guest_ingress(&config)?;
    assert!(config.contains(NODE));
    assert!(config.contains("test-benchmark.saygm.com"));
    for key in KEY.split(';') {
        assert!(config.contains(&slots::derive_slot_id("gemini", key, NODE)?));
        assert!(!config.contains(key));
    }
    let mut env = vars();
    let output = run.path().join("unexpected-config");
    env.push(("GM_START_RENDER_ONLY".into(), "1".into()));
    env.push(("GM_RENDERED_CONFIG".into(), output.clone().into_os_string()));
    env.push(("GM_BENCHMARK_HOST".into(), "invalid.example".into()));
    let error = start(env, run.path(), Path::new(TEMPLATES), Mode::Disabled).expect_err("blocked");
    assert!(error.to_string().contains("attestation and HTTP/2"));
    assert!(!output.exists());
    Ok(())
}

#[test]
fn only_measured_network_and_owner_names_are_accepted() {
    for bad in ["", "Testnet", "test", "mainnet ", "redacted-value"] {
        let mut env = vars();
        env[0].1 = bad.into();
        let err = measured_inputs(env).expect_err("invalid network");
        assert_eq!(err.to_string(), "GM_NETWORK must be mainnet or testnet");
    }
    let mut env = vars();
    env[0].1 = "mainnet".into();
    assert_eq!(
        measured_inputs(env).expect("mainnet").0,
        "benchmark.saygm.com"
    );
    for i in [0, 1] {
        let mut env = vars();
        let var = env.remove(i);
        assert!(measured_inputs(env).is_err());
        let mut env = vars();
        env.push(var);
        assert!(measured_inputs(env).is_err());
    }
    for rule in ENV_VALUE_RULES {
        let mut env = vars();
        env.push((rule.name.into(), "redacted-value".into()));
        let err = measured_inputs(env).expect_err("inherited provider input");
        assert!(!err.to_string().contains("redacted"));
        assert!(err.to_string().contains(rule.name));
    }
}

#[test]
fn refuses_missing_empty_oversized_and_malformed_files_without_echo() -> Result<()> {
    for node in [
        None,
        Some(b"".as_slice()),
        Some(b"short"),
        Some(&[b'a'; 129]),
    ] {
        let run = mount(node, Some(KEY.as_bytes()))?;
        assert!(refusal(run.path()).contains(NODE_SECRET));
    }
    for key in [
        None,
        Some(b"".as_slice()),
        Some(b"redacted\xff"),
        Some(b"redacted\n"),
        Some(b"redacted; key"),
        Some(b"redacted$"),
        Some(&[b'a'; 4097]),
    ] {
        let run = mount(Some(NODE.as_bytes()), key)?;
        assert!(refusal(run.path()).contains(GOOGLE));
    }
    for (bad, expected) in [
        ("redacted;;key", "empty slot"),
        ("redacted;b;c;d;e;f;g;h;i", "at most 8"),
    ] {
        let run = mount(Some(NODE.as_bytes()), Some(bad.as_bytes()))?;
        assert!(refusal(run.path()).contains(expected));
    }
    Ok(())
}

#[test]
fn refuses_extra_files_links_directories_and_writable_values() -> Result<()> {
    let run = mount(Some(NODE.as_bytes()), Some(KEY.as_bytes()))?;
    fs::write(run.path().join("secrets/redacted-unknown"), "redacted")?;
    assert!(refusal(run.path()).contains("unexpected secret"));

    let run = mount(Some(NODE.as_bytes()), None)?;
    let key = run.path().join("secrets").join(GOOGLE);
    symlink(NODE_SECRET, &key)?;
    assert!(refusal(run.path()).contains("regular file"));

    let run = mount(Some(NODE.as_bytes()), None)?;
    fs::create_dir(run.path().join("secrets").join(GOOGLE))?;
    assert!(refusal(run.path()).contains("regular file"));

    let run = mount(Some(NODE.as_bytes()), Some(KEY.as_bytes()))?;
    let key = run.path().join("secrets").join(GOOGLE);
    fs::hard_link(&key, run.path().join("alias"))?;
    assert!(refusal(run.path()).contains("one link"));

    let run = mount(Some(NODE.as_bytes()), Some(KEY.as_bytes()))?;
    let key = run.path().join("secrets").join(GOOGLE);
    fs::set_permissions(key, Permissions::from_mode(0o644))?;
    assert!(refusal(run.path()).contains("read-only"));

    let other = tempdir()?;
    symlink(run.path().join("secrets"), other.path().join("secrets"))?;
    assert!(refusal(other.path()).contains("open /run/secrets"));
    Ok(())
}

#[test]
fn rejects_unmeasured_or_malformed_secret_names_before_opening_files() -> Result<()> {
    let run = tempdir()?;
    for csv in [
        "GM_NODE_SECRET,GOOGLE_API_KEY,redacted",
        "GM_NODE_SECRET,GOOGLE_API_KEY,GOOGLE_API_KEY",
        "GOOGLE_API_KEY,GM_NODE_SECRET",
        "GM_NODE_SECRET,GOOGLE_API_KEY,OPENAI_UPSTREAM",
        "GM_NODE_SECRET,GOOGLE_API_KEY,OPENAI_API_KEY=redacted",
        "GM_NODE_SECRET",
        "GOOGLE_API_KEY",
    ] {
        let mut env = vars();
        env[1].1 = csv.into();
        let err = start(env, run.path(), Path::new(TEMPLATES), Mode::Disabled)
            .expect_err("invalid names");
        let message = format!("{err:#}");
        assert!(!message.contains("redacted") && !message.contains("/run/secrets"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn supports_execute_only_mount_and_rejects_unexpected_known_names() -> Result<()> {
    let run = mount(Some(NODE.as_bytes()), Some(KEY.as_bytes()))?;
    let dir = run.path().join("secrets");
    fs::set_permissions(&dir, Permissions::from_mode(0o111))?;
    let message = refusal(run.path());
    fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
    assert!(message.contains("attestation and HTTP/2"), "{message}");

    fs::write(dir.join("OPENAI_API_KEY"), "redacted")?;
    fs::set_permissions(&dir, Permissions::from_mode(0o111))?;
    let message = refusal(run.path());
    fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
    assert!(message.contains("unexpected secret"), "{message}");
    Ok(())
}

#[test]
fn every_direct_provider_uses_its_registry_slot_namespace() -> Result<()> {
    let run = mount(Some(NODE.as_bytes()), None)?;
    let mut names = vec![NODE_SECRET];
    for (_, name) in direct_providers() {
        names.push(name);
        let path = run.path().join("secrets").join(name);
        fs::write(&path, KEY)?;
        fs::set_permissions(path, Permissions::from_mode(0o444))?;
    }
    names.sort_unstable();
    validate_secret_names(&names)?;
    let dir = open_secrets(run.path(), &names)?;
    let (benchmark, _) = measured_inputs(vars())?;
    let base = assemble(
        &dir,
        &names,
        benchmark,
        Path::new(TEMPLATES),
        Mode::Disabled,
    )?;
    let config = envoy::configure(base, Mode::Disabled)?;
    for (provider, _) in direct_providers() {
        for key in KEY.split(';') {
            let id = slots::derive_slot_id(provider.as_str(), key, NODE)?;
            assert!(config.contains(&id), "missing {provider} slot");
        }
    }
    Ok(())
}

fn local_config(node: &str, key: &str, benchmark: &str) -> Result<String> {
    mock_config(node, key, benchmark, Mode::Local)
}

fn mock_config(node: &str, key: &str, benchmark: &str, mode: Mode) -> Result<String> {
    let run = mount(Some(node.as_bytes()), Some(key.as_bytes()))?;
    let dir = run.path().join("secrets");
    fs::rename(dir.join(GOOGLE), dir.join("OPENAI_API_KEY"))?;
    let names = [NODE_SECRET, "OPENAI_API_KEY"];
    let directory = open_secrets(run.path(), &names)?;
    let base = assemble(&directory, &names, benchmark, Path::new(TEMPLATES), mode)?;
    envoy::configure(base, mode)
}

#[test]
fn canary_requires_disposable_testnet_fixtures_and_has_no_upstream() -> Result<()> {
    let node = format!("gm-pilot-{}", "ab".repeat(32));
    assert!(mock_config(&node, KEY, TESTNET_BENCHMARK, Mode::Canary).is_err());
    assert!(mock_config(&node, TEST_KEY, "benchmark.saygm.com", Mode::Canary).is_err());
    let cfg = mock_config(&node, TEST_KEY, TESTNET_BENCHMARK, Mode::Canary)?;
    let root = check_guest_ingress(&cfg)?;
    assert_eq!(root["static_resources"]["clusters"], serde_json::json!([]));
    assert!(cfg.contains("data: [DONE]"));
    assert!(cfg.contains("text/event-stream"));
    let guard = root.pointer("/static_resources/listeners/0/filter_chains/0/filters/0/typed_config/http_filters/0/typed_config/default_source_code/inline_string").and_then(serde_json::Value::as_str).context("missing routing guard")?;
    assert!(guard.contains("x-gm-provider") && guard.contains("x-gm-upstream-slot"));
    Ok(())
}

#[test]
fn private_pilot_requires_disposable_credentials_and_only_uses_loopback() -> Result<()> {
    let node = format!("gm-pilot-{}", "ab".repeat(32));
    for bad in [TEST_NODE, NODE, &node[..72], &node.to_uppercase()] {
        assert!(mock_config(bad, TEST_KEY, TESTNET_BENCHMARK, Mode::Pilot).is_err());
    }
    assert!(local_config(&node, TEST_KEY, TESTNET_BENCHMARK).is_err());
    assert!(mock_config(&node, KEY, TESTNET_BENCHMARK, Mode::Pilot).is_err());
    assert!(mock_config(&node, TEST_KEY, "benchmark.saygm.com", Mode::Pilot).is_err());
    let cfg = mock_config(&node, TEST_KEY, TESTNET_BENCHMARK, Mode::Pilot)?;
    let root = check_guest_ingress(&cfg)?;
    let clusters = root["static_resources"]["clusters"]
        .as_array()
        .expect("clusters");
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0]["type"], "STATIC");
    assert_eq!(
        clusters[0]["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
            ["socket_address"]["address"],
        "127.0.0.1"
    );
    Ok(())
}

#[test]
fn local_test_rejects_non_fixture_inputs_before_launch() -> Result<()> {
    for (node, key, benchmark) in [
        (NODE, TEST_KEY, TESTNET_BENCHMARK),
        (TEST_NODE, KEY, TESTNET_BENCHMARK),
        (TEST_NODE, TEST_KEY, "benchmark.saygm.com"),
    ] {
        let err = local_config(node, key, benchmark).expect_err("not the exact fixture");
        let message = format!("{err:#}");
        assert!(!message.contains(node) && !message.contains(key));
        assert!(message.contains("synthetic"), "{message}");
    }
    let run = mount(Some(TEST_NODE.as_bytes()), Some(TEST_KEY.as_bytes()))?;
    let err =
        start(vars(), run.path(), Path::new(TEMPLATES), Mode::Local).expect_err("wrong provider");
    assert!(err.to_string().contains("fixed synthetic secret names"));
    Ok(())
}

fn check_guest_ingress(config: &str) -> Result<serde_json::Value> {
    let root: serde_json::Value = serde_json::from_str(config)?;
    assert!(root.get("admin").is_none());
    for stale in [
        "gm-ratls",
        "attestd",
        "metrics_admin",
        // The CEL response mapper shares the access_loggers namespace.
        "\"access_log\":",
    ] {
        assert!(!config.contains(stale), "unexpected {stale}");
    }
    let listeners = root["static_resources"]["listeners"]
        .as_array()
        .expect("listeners");
    assert_eq!(listeners.len(), 1);
    let ingress = &listeners[0];
    assert_eq!(ingress["name"], "ingress");
    assert_eq!(ingress["address"]["socket_address"]["port_value"], 8080);
    let chain = &ingress["filter_chains"][0];
    assert!(chain.get("transport_socket").is_none());
    assert!(chain.get("transport_socket_connect_timeout").is_none());
    let hcm = &chain["filters"][0]["typed_config"];
    assert_eq!(hcm["codec_type"], "AUTO");
    assert_eq!(
        hcm["http2_protocol_options"]["max_concurrent_streams"],
        1024
    );
    assert!(hcm.get("access_log").is_none());
    let routes = &hcm["route_config"]["virtual_hosts"][0]["routes"];
    assert_eq!(routes[0]["match"]["path"], "/attestation/info");
    assert_eq!(routes[0]["direct_response"]["status"], 404);
    Ok(root)
}

#[test]
fn local_test_routes_authenticated_chat_only_to_mock() -> Result<()> {
    let config = local_config(TEST_NODE, TEST_KEY, TESTNET_BENCHMARK)?;
    let root = check_guest_ingress(&config)?;
    assert!(!config.contains(TEST_KEY));
    assert!(config.contains(&slots::derive_slot_id("openai", TEST_KEY, TEST_NODE)?));
    assert!(config.contains("GM_OPENAI_KEY_SLOT_1"));
    let resources = &root["static_resources"];
    let clusters = resources["clusters"].as_array().expect("clusters");
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0]["name"], "mock");
    let socket = &clusters[0]["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]
        ["address"]["socket_address"];
    assert_eq!(socket["address"], "mock");
    assert_eq!(socket["port_value"], 8081);
    let hcm = &resources["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"];
    let routes = hcm["route_config"]["virtual_hosts"][0]["routes"]
        .as_array()
        .expect("routes");
    assert_eq!(routes.len(), 3);
    assert_eq!(routes[1]["match"]["path"], "/v1/chat/completions");
    assert_eq!(
        routes[1]["match"]["headers"][0]["string_match"]["exact"],
        "openai"
    );
    assert_eq!(
        routes[1]["match"]["headers"][1]["string_match"]["exact"],
        "POST"
    );
    assert_eq!(routes[1]["route"]["cluster"], "mock");
    assert_eq!(routes[2]["direct_response"]["status"], 501);
    Ok(())
}
