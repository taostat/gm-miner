#![cfg(unix)]
#![expect(
    clippy::expect_used,
    reason = "integration tests intentionally fail hard on unexpected command output"
)]

mod common;

use common::{executable, write_test_env};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cli crate must live under repo root")
        .to_owned()
}

/// The loopback port start.sh waits on before starting Envoy.
const REDPILL_PORT: u16 = 8086;

/// Tests that bind [`REDPILL_PORT`] run one at a time.
static REDPILL_PORT_LOCK: Mutex<()> = Mutex::new(());

fn redpill_port() -> MutexGuard<'static, ()> {
    REDPILL_PORT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The marker the Redpill proxy mock writes once it listens.
const REDPILL_BOUND: &str = "gm-phala-verify-proxy-bound";

/// Mock lines that bind `port` after `GM_TEST_BIND_DELAY` seconds, write
/// [`REDPILL_BOUND`], then listen, for as long as the mock runs: the marker
/// exists before anything can connect. A failed bind ends the listener, and
/// with it the mock.
fn listener(port: u16) -> String {
    format!(
        r#"python3 -c '
import pathlib, socket, sys, time
time.sleep(float(sys.argv[2]))
server = socket.socket()
server.bind(("127.0.0.1", int(sys.argv[1])))
pathlib.Path(sys.argv[3]).touch()
server.listen()
time.sleep(60)
' {port} "${{GM_TEST_BIND_DELAY:-0}}" "${{GM_TEST_MARKERS}}/{REDPILL_BOUND}" </dev/null >/dev/null 2>&1 &
listener=$!
"#
    )
}

/// A service mock: records its start and its SIGTERM. With
/// `GM_TEST_<NAME>_EXIT` set it exits with that status once the services
/// named in `GM_TEST_EXIT_AFTER` (default: the attestation server and
/// Envoy) are up; otherwise it runs until terminated. The Redpill proxy
/// mock listens on [`REDPILL_PORT`] and runs only as long as its listener;
/// the Envoy mock records whether that listener was bound when it started.
/// The attestation server mock passes the Azure one-shot check and never
/// reports Azure readiness.
fn service(name: &str) -> String {
    let setup = match name {
        "gm-miner-attestd" => "case \"${1:-}\" in\n  \
                               --verify-azure-once) exit 0 ;;\n  \
                               --check-ready) exit 1 ;;\n\
                               esac\n"
            .to_owned(),
        "gm-phala-verify-proxy" => listener(REDPILL_PORT),
        "envoy" => format!(
            "[[ -e \"${{GM_TEST_MARKERS}}/{REDPILL_BOUND}\" ]] && \\\n  \
             touch \"${{GM_TEST_MARKERS}}/envoy-after-redpill\"\n"
        ),
        _ => String::new(),
    };
    format!(
        r#"#!/usr/bin/env bash
sleeper=""
listener=""
trap '[[ -n "$listener" ]] && kill "$listener" 2>/dev/null' EXIT
trap 'touch "${{GM_TEST_MARKERS}}/{name}-term"; [[ -n "$sleeper" ]] && kill "$sleeper" 2>/dev/null; exit 0' TERM
{setup}touch "${{GM_TEST_MARKERS}}/{name}"
exit_var="GM_TEST_{upper}_EXIT"
if [[ -n "${{!exit_var:-}}" ]]; then
  # Exit only once every service is up, so the container stops each of them.
  for peer in ${{GM_TEST_EXIT_AFTER:-gm-miner-attestd envoy}}; do
    for _ in $(seq 200); do
      [[ -e "${{GM_TEST_MARKERS}}/${{peer}}" ]] && break
      sleep 0.05
    done
  done
  exit "${{!exit_var}}"
fi
if [[ -n "$listener" ]]; then
  sleeper=$listener
else
  sleep 30 </dev/null >/dev/null 2>&1 &
  sleeper=$!
fi
wait "$sleeper"
"#,
        upper = name.to_ascii_uppercase().replace('-', "_"),
    )
}

struct Runtime {
    markers: PathBuf,
    command: Command,
}

fn runtime(keys: &[(&str, &str)], exits: &[(&str, u8)]) -> Runtime {
    runtime_with(keys, exits, &[])
}

fn runtime_with(keys: &[(&str, &str)], exits: &[(&str, u8)], settings: &[(&str, &str)]) -> Runtime {
    let root = tempfile::tempdir().expect("temp runtime").keep();
    let bin = root.join("bin");
    let markers = root.join("markers");
    fs::create_dir_all(&bin).expect("create mock bin");
    fs::create_dir_all(&markers).expect("create marker dir");
    executable(&bin.join("gm-miner-ratls"), "#!/usr/bin/env bash\nexit 0\n");
    for name in [
        "gm-miner-attestd",
        "gm-chutes-verify-proxy",
        "gm-kubetee-verify-proxy",
        "gm-phala-verify-proxy",
        "envoy",
    ] {
        executable(&bin.join(name), &service(name));
    }
    let exit_vars: Vec<(String, String)> = exits
        .iter()
        .map(|(name, status)| {
            (
                format!(
                    "GM_TEST_{}_EXIT",
                    name.to_ascii_uppercase().replace('-', "_")
                ),
                status.to_string(),
            )
        })
        .collect();
    let mut test_env = vec![("GM_TEST_MARKERS", markers.display().to_string())];
    test_env.extend(
        exit_vars
            .iter()
            .map(|(name, value)| (name.as_str(), value.clone())),
    );
    test_env.extend(
        settings
            .iter()
            .map(|(name, value)| (*name, (*value).to_owned())),
    );
    write_test_env(&bin, &test_env);
    let mut command = Command::new("bash");
    command
        .arg(repo_root().join("image/start.sh"))
        .env_clear()
        .env("PATH", format!("{}:/bin:/usr/bin", bin.display()))
        .env("GM_ENVOY_TEMPLATE_DIR", repo_root().join("image/envoy"))
        .env("GM_RENDERED_CONFIG", root.join("envoy.yaml"))
        .env("GMCLI_BIN", env!("CARGO_BIN_EXE_gmcli"))
        .env("GM_NETWORK", "testnet")
        .envs(keys.iter().copied());
    Runtime { markers, command }
}

fn run(runtime: &mut Runtime) -> Output {
    runtime.command.output().expect("run start.sh")
}

fn wait_for(markers: &Path, name: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !markers.join(name).exists() {
        assert!(Instant::now() < deadline, "{name} never started");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn terminate(child: Child) -> Output {
    let status = Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status()
        .expect("send SIGTERM");
    assert!(status.success());
    child.wait_with_output().expect("collect start.sh output")
}

/// Each key-gated verification proxy: its key, its binary and the name
/// start.sh gives it when it exits.
const PROXIES: [(&str, &str, &str); 3] = [
    ("CHUTES_API_KEY", "gm-chutes-verify-proxy", "Chutes"),
    ("KUBETEE_API_KEY", "gm-kubetee-verify-proxy", "KubeTEE"),
    ("REDPILL_API_KEY", "gm-phala-verify-proxy", "Redpill"),
];

#[test]
fn a_key_starts_its_verification_proxy_under_supervision() {
    let _port = redpill_port();
    for (key, proxy, _) in PROXIES {
        let mut runtime = runtime(&[(key, "provider-key")], &[("envoy", 17)]);
        let output = run(&mut runtime);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(17), "{stderr}");
        assert!(runtime.markers.join(proxy).exists(), "{proxy} not started");
        assert!(
            runtime.markers.join(format!("{proxy}-term")).exists(),
            "{proxy} was not stopped with the container"
        );
    }
}

#[test]
fn without_its_key_no_proxy_is_started() {
    let mut runtime = runtime(&[("OPENAI_API_KEY", "openai-key")], &[("envoy", 17)]);
    let output = run(&mut runtime);
    assert_eq!(output.status.code(), Some(17));
    assert!(runtime.markers.join("envoy").exists());
    for (_, proxy, _) in PROXIES {
        assert!(!runtime.markers.join(proxy).exists(), "{proxy} started");
    }
}

#[test]
fn a_proxy_exit_brings_down_the_container_and_names_it() {
    let _port = redpill_port();
    for (key, proxy, label) in PROXIES {
        let mut runtime = runtime(&[(key, "provider-key")], &[(proxy, 23)]);
        let output = run(&mut runtime);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(23), "{stderr}");
        assert!(
            stderr.contains(&format!("{label} verification proxy exited (status 23)")),
            "{stderr}"
        );
        assert!(runtime.markers.join("envoy-term").exists());
        assert!(runtime.markers.join("gm-miner-attestd-term").exists());
    }
}

#[test]
fn sigterm_stops_every_proxy_with_every_other_service() {
    let _port = redpill_port();
    let mut runtime = runtime(
        &[
            ("CHUTES_API_KEY", "chutes-key"),
            ("KUBETEE_API_KEY", "kubetee-key"),
            ("REDPILL_API_KEY", "redpill-key"),
        ],
        &[],
    );
    let child = runtime
        .command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start start.sh");
    let services = [
        "gm-chutes-verify-proxy",
        "gm-kubetee-verify-proxy",
        "gm-phala-verify-proxy",
        "envoy",
        "gm-miner-attestd",
    ];
    // A mock records its start only once its TERM trap is installed.
    for service in services {
        wait_for(&runtime.markers, service);
    }
    let output = terminate(child);
    assert_eq!(output.status.code(), Some(1));
    for service in services {
        assert!(
            runtime.markers.join(format!("{service}-term")).exists(),
            "{service} was not stopped"
        );
    }
}

#[test]
fn envoy_starts_only_once_the_redpill_proxy_is_listening() {
    let _port = redpill_port();
    let mut runtime = runtime_with(
        &[("REDPILL_API_KEY", "redpill-key")],
        &[("envoy", 17)],
        &[("GM_TEST_BIND_DELAY", "1")],
    );
    let output = run(&mut runtime);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(17), "{stderr}");
    assert!(
        runtime.markers.join("envoy-after-redpill").exists(),
        "Envoy started before the Redpill proxy listened: {stderr}"
    );
}

#[test]
fn a_proxy_exit_during_the_azure_readiness_wait_stops_startup() {
    let _port = redpill_port();
    for (key, proxy, label) in PROXIES {
        let mut runtime = runtime_with(
            &[
                (key, "provider-key"),
                ("OPENAI_UPSTREAM", "azure"),
                ("AZURE_OPENAI_ENDPOINT", "https://gm-test.openai.azure.com"),
                ("AZURE_OPENAI_API_KEY", "azure-key"),
                ("GM_NODE_SECRET", "test-node-secret-0001"),
            ],
            &[(proxy, 23)],
            &[("GM_TEST_EXIT_AFTER", "gm-miner-attestd")],
        );
        let mut child = runtime
            .command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn start.sh");
        let deadline = Instant::now() + Duration::from_secs(20);
        while child.try_wait().expect("poll start.sh").is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let exited = child.try_wait().expect("poll start.sh").is_some();
        let output = if exited {
            child.wait_with_output().expect("collect start.sh output")
        } else {
            terminate(child)
        };
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            exited,
            "startup kept waiting after the {label} proxy exited: {stderr}"
        );
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "{label} verification proxy exited before Azure readiness"
            )),
            "{stderr}"
        );
        assert!(runtime.markers.join("gm-miner-attestd-term").exists());
        assert!(!runtime.markers.join("envoy").exists());
    }
}

#[test]
fn a_redpill_port_already_in_use_stops_startup_before_envoy() {
    let _port = redpill_port();
    let _held = std::net::TcpListener::bind(("127.0.0.1", REDPILL_PORT));
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", REDPILL_PORT)).is_ok(),
        "the test could not occupy the port"
    );
    let mut runtime = runtime(&[("REDPILL_API_KEY", "redpill-key")], &[("envoy", 17)]);
    let output = run(&mut runtime);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("127.0.0.1:8086 is already in use"),
        "{stderr}"
    );
    assert!(!runtime.markers.join("gm-phala-verify-proxy").exists());
    assert!(!runtime.markers.join("envoy").exists());
}
