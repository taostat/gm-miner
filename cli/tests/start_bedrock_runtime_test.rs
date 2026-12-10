//! `image/start.sh` with Bedrock Runtime credentials: the adapter runs under
//! supervision beside the rest of the miner, and its exit stops the container.
//!
//! The adapter decides admission itself (a region it has not verified answers
//! 503); these tests cover the process contract start.sh owes it. Its mock
//! binds the adapter's fixed loopback port, so the tests run one at a time.
#![cfg(unix)]
#![expect(
    clippy::expect_used,
    reason = "integration tests intentionally fail hard on unexpected command output"
)]

mod common;

use common::{executable, write_test_env};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;

static LOOPBACK_PORTS: Mutex<()> = Mutex::new(());

const RUNTIME_KEYS: [(&str, &str); 2] = [
    ("BEDROCK_RUNTIME_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
    ("BEDROCK_RUNTIME_SECRET_ACCESS_KEY", "runtime/secret+key"),
];

const MANTLE_KEYS: [(&str, &str); 3] = [
    ("ANTHROPIC_UPSTREAM", "bedrock"),
    ("BEDROCK_REGION", "us-east-1"),
    ("BEDROCK_API_KEY", "mantle-key"),
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cli crate must live under repo root")
        .to_owned()
}

/// A service mock that records its start and its SIGTERM. Given a `port`, it
/// listens there first, as the adapters do. With `GM_TEST_<NAME>_EXIT` set it
/// exits with that status once attestd and Envoy are up.
fn service(name: &str, port: Option<u16>) -> String {
    let upper = name.to_ascii_uppercase().replace('-', "_");
    let port = port.map_or_else(|| "0".to_owned(), |port| port.to_string());
    format!(
        r#"#!/usr/bin/env bash
exec python3 -I -c '
import os, signal, socket, sys, time
markers = os.environ["GM_TEST_MARKERS"]
name = "{name}"
def stop(*_):
    open(os.path.join(markers, name + "-term"), "w").close()
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
if {port}:
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", {port}))
    listener.listen()
open(os.path.join(markers, name), "w").close()
status = os.environ.get("GM_TEST_{upper}_EXIT")
if status:
    for peer in ("gm-miner-attestd", "envoy"):
        for _ in range(400):
            if os.path.exists(os.path.join(markers, peer)):
                break
            time.sleep(0.05)
    sys.exit(int(status))
time.sleep(60)
'
"#
    )
}

struct Runtime {
    root: PathBuf,
    markers: PathBuf,
    output: Output,
}

impl Runtime {
    fn started(&self, name: &str) -> bool {
        self.markers.join(name).exists()
    }

    fn stopped(&self, name: &str) -> bool {
        self.markers.join(format!("{name}-term")).exists()
    }

    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.output.stderr).into_owned()
    }

    fn rendered(&self) -> Value {
        let text = fs::read_to_string(self.root.join("envoy.yaml")).expect("rendered config");
        serde_json::from_str(&text).expect("rendered config is JSON")
    }
}

fn run(keys: &[(&str, &str)], exits: &[(&str, u8)]) -> Runtime {
    let _ports = LOOPBACK_PORTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let root = tempfile::tempdir().expect("temp runtime").keep();
    let bin = root.join("bin");
    let markers = root.join("markers");
    fs::create_dir_all(&bin).expect("create mock bin");
    fs::create_dir_all(&markers).expect("create marker dir");
    executable(&bin.join("gm-miner-ratls"), "#!/usr/bin/env bash\nexit 0\n");
    for (name, port) in [
        ("gm-miner-attestd", None),
        ("envoy", None),
        ("gm-bedrock-mantle-proxy", Some(8085)),
        ("gm-bedrock-runtime-proxy", Some(8086)),
    ] {
        executable(&bin.join(name), &service(name, port));
    }
    let mut settings = vec![("GM_TEST_MARKERS".to_owned(), markers.display().to_string())];
    for (name, status) in exits {
        let upper = name.to_ascii_uppercase().replace('-', "_");
        settings.push((format!("GM_TEST_{upper}_EXIT"), status.to_string()));
    }
    let settings: Vec<(&str, String)> = settings
        .iter()
        .map(|(name, value)| (name.as_str(), value.clone()))
        .collect();
    write_test_env(&bin, &settings);
    let output = Command::new("bash")
        .arg(repo_root().join("image/start.sh"))
        .env_clear()
        .env("PATH", format!("{}:/bin:/usr/bin", bin.display()))
        .env("GM_ENVOY_TEMPLATE_DIR", repo_root().join("image/envoy"))
        .env("GM_RENDERED_CONFIG", root.join("envoy.yaml"))
        .env("GMCLI_BIN", env!("CARGO_BIN_EXE_gmcli"))
        .env("GM_NETWORK", "testnet")
        .env("GM_NODE_SECRET", "test-node-secret-0001")
        .envs(keys.iter().copied())
        .output()
        .expect("run start.sh");
    Runtime {
        root,
        markers,
        output,
    }
}

fn route_clusters(config: &Value) -> Vec<String> {
    let routes = config["static_resources"]["listeners"]
        .as_array()
        .expect("listeners")
        .iter()
        .find(|listener| listener["name"] == "ingress")
        .expect("ingress listener")["filter_chains"][0]["filters"][0]["typed_config"]
        ["route_config"]["virtual_hosts"][0]["routes"]
        .as_array()
        .expect("routes")
        .clone();
    routes
        .iter()
        .filter_map(|route| route["route"]["cluster"].as_str().map(str::to_owned))
        .collect()
}

/// The adapter refusing every region keeps running, so Mantle and Envoy are
/// not taken down with it.
#[test]
fn runtime_adapter_runs_beside_mantle_until_the_container_stops() {
    let keys: Vec<_> = RUNTIME_KEYS.into_iter().chain(MANTLE_KEYS).collect();
    let runtime = run(&keys, &[("envoy", 17)]);
    let stderr = runtime.stderr();
    assert_eq!(runtime.output.status.code(), Some(17), "{stderr}");
    for service in ["gm-bedrock-runtime-proxy", "gm-bedrock-mantle-proxy"] {
        assert!(runtime.started(service), "{service} not started: {stderr}");
        assert!(runtime.stopped(service), "{service} not stopped: {stderr}");
    }
    let clusters = route_clusters(&runtime.rendered());
    assert!(clusters.iter().any(|c| c == "bedrock_runtime_adapter"));
    assert!(clusters.iter().any(|c| c == "bedrock_mantle_adapter"));
}

#[test]
fn runtime_adapter_exit_stops_the_container_and_names_it() {
    let keys: Vec<_> = RUNTIME_KEYS.into_iter().chain(MANTLE_KEYS).collect();
    let runtime = run(&keys, &[("gm-bedrock-runtime-proxy", 1)]);
    let stderr = runtime.stderr();
    assert_eq!(runtime.output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("Bedrock Runtime adapter exited (status 1) — stopping container"),
        "{stderr}"
    );
    for service in ["envoy", "gm-miner-attestd", "gm-bedrock-mantle-proxy"] {
        assert!(runtime.stopped(service), "{service} not stopped: {stderr}");
    }
}

#[test]
fn without_runtime_credentials_no_adapter_or_route_exists() {
    let runtime = run(&MANTLE_KEYS, &[("envoy", 17)]);
    let stderr = runtime.stderr();
    assert_eq!(runtime.output.status.code(), Some(17), "{stderr}");
    assert!(!runtime.started("gm-bedrock-runtime-proxy"));
    let clusters = route_clusters(&runtime.rendered());
    assert!(!clusters.iter().any(|c| c == "bedrock_runtime_adapter"));
}

#[test]
fn one_runtime_credential_without_the_other_refuses_to_start() {
    for (name, value) in RUNTIME_KEYS {
        let runtime = run(&[("GOOGLE_API_KEY", "google-key"), (name, value)], &[]);
        let stderr = runtime.stderr();
        assert_eq!(runtime.output.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("BEDROCK_RUNTIME_ACCESS_KEY_ID and BEDROCK_RUNTIME_SECRET_ACCESS_KEY"),
            "{stderr}"
        );
        assert!(!runtime.started("gm-bedrock-runtime-proxy"));
        assert!(!runtime.started("envoy"));
    }
}

#[test]
fn runtime_credentials_need_a_node_secret() {
    let output = Command::new("bash")
        .arg(repo_root().join("image/start.sh"))
        .env_clear()
        .env("PATH", "/bin:/usr/bin")
        .env("GM_START_RENDER_ONLY", "1")
        .env("GMCLI_BIN", env!("CARGO_BIN_EXE_gmcli"))
        .env("GM_ENVOY_TEMPLATE_DIR", repo_root().join("image/envoy"))
        .env("GM_NETWORK", "testnet")
        .envs(RUNTIME_KEYS)
        .output()
        .expect("run start.sh");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("GM_NODE_SECRET"), "{stderr}");
}
