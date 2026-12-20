#![cfg(unix)]
#![expect(clippy::expect_used, reason = "runtime fixtures fail on unexpected IO")]

mod common;

use common::{executable, write_test_env};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn cloud_start(fail_before_ready: bool) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root");
    let temp = tempfile::tempdir().expect("runtime fixture");
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).expect("bin directory");
    executable(&bin.join("gm-miner-ratls"), "#!/bin/bash\nexit 0\n");
    executable(
        &bin.join("gm-miner-attestd"),
        r#"#!/bin/bash
if [[ "${1:-}" == "--verify-azure-once" ]]; then exit 0; fi
if [[ "${1:-}" == "--check-ready" ]]; then
  [[ -e "${MARKERS}/ready" ]]
  exit $?
fi
sleep 0.3
if [[ "${FAIL_READY}" == 1 ]]; then exit 23; fi
touch "${MARKERS}/ready"
for ((attempt = 0; attempt < 100; attempt++)); do
  if [[ -e "${MARKERS}/envoy" ]]; then exit 23; fi
  sleep 0.1
done
exit 24
"#,
    );
    executable(
        &bin.join("envoy"),
        r#"#!/bin/bash
if [[ ! -e "${MARKERS}/ready" ]]; then touch "${MARKERS}/early"; fi
touch "${MARKERS}/${0##*/}"
trap 'touch "${MARKERS}/${0##*/}-stopped"; exit 0' TERM
while true; do sleep 0.1; done
"#,
    );
    write_test_env(
        &bin,
        &[
            ("MARKERS", temp.path().display().to_string()),
            ("FAIL_READY", u8::from(fail_before_ready).to_string()),
        ],
    );
    let output = entrypoint_command(root, temp.path())
        .output()
        .expect("run entrypoint with stub services");
    assert!(
        !output.status.success(),
        "attestd exit must stop entrypoint"
    );
    assert!(
        !temp.path().join("early").exists(),
        "data plane started before readiness"
    );
    assert_eq!(
        temp.path().join("envoy").exists(),
        !fail_before_ready,
        "envoy: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    if !fail_before_ready {
        assert!(
            temp.path().join("envoy-stopped").exists(),
            "envoy must die with attestd"
        );
    }
}

fn entrypoint_command(root: &Path, markers: &Path) -> Command {
    let mut command = Command::new("bash");
    command
        .arg(root.join("image/start.sh"))
        .env_clear()
        .env(
            "PATH",
            format!("{}:/bin:/usr/bin", markers.join("bin").display()),
        )
        .env("GM_NETWORK", "testnet")
        .env("GM_ENVOY_TEMPLATE_DIR", root.join("image/envoy"))
        .env("GM_RENDERED_CONFIG", markers.join("envoy.yaml"))
        .env("GMCLI_BIN", env!("CARGO_BIN_EXE_gmcli"))
        .env("GM_NODE_SECRET", "test-node-secret-0001")
        .env("ANTHROPIC_UPSTREAM", "foundry")
        .env(
            "AZURE_FOUNDRY_ENDPOINT",
            "https://acct.services.ai.azure.com",
        )
        .env("AZURE_FOUNDRY_API_KEY", "anthropic-key")
        .env("OPENAI_UPSTREAM", "azure")
        .env("AZURE_OPENAI_ENDPOINT", "https://acct.openai.azure.com")
        .env("AZURE_OPENAI_API_KEY", "azure-key");
    command
}

#[test]
fn cloud_data_plane_waits_for_serving_gate_and_dies_with_attestd() {
    cloud_start(false);
}

#[test]
fn failed_serving_gate_never_starts_cloud_data_plane() {
    cloud_start(true);
}

fn wait_for_file(path: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    path.exists()
}

#[test]
fn termination_during_readiness_wait_stops_children() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root");
    let temp = tempfile::tempdir().expect("runtime fixture");
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).expect("bin directory");
    executable(&bin.join("gm-miner-ratls"), "#!/bin/bash\nexit 0\n");
    executable(
        &bin.join("gm-miner-attestd"),
        r#"#!/bin/bash
if [[ "${1:-}" == "--verify-azure-once" ]]; then exit 0; fi
if [[ "${1:-}" == "--check-ready" ]]; then exit 1; fi
trap 'touch "${MARKERS}/attestd-stopped"; exit 0' TERM
echo "$$" > "${MARKERS}/attestd-pid"
while true; do sleep 0.1; done
"#,
    );
    executable(
        &bin.join("envoy"),
        r#"#!/bin/bash
touch "${MARKERS}/early"
exit 0
"#,
    );
    write_test_env(&bin, &[("MARKERS", temp.path().display().to_string())]);
    let mut child = entrypoint_command(root, temp.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start entrypoint");
    let pid_file = temp.path().join("attestd-pid");
    let started = wait_for_file(&pid_file);
    Command::new("/bin/kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("terminate entrypoint");
    let stopped = started && wait_for_file(&temp.path().join("attestd-stopped"));
    // Clean up the deliberately orphaned fixture even against the broken entrypoint.
    let _ = child.kill();
    child.wait().expect("reap entrypoint");
    if let Ok(pid) = fs::read_to_string(pid_file) {
        let _ = Command::new("/bin/kill")
            .args(["-TERM", pid.trim()])
            .stderr(Stdio::null())
            .status();
        let _ = wait_for_file(&temp.path().join("attestd-stopped"));
    }
    assert!(started, "attestd must reach the readiness wait");
    assert!(
        stopped,
        "TERM while waiting for readiness must reach attestd"
    );
    assert!(
        !temp.path().join("early").exists(),
        "shutdown must not start the data plane"
    );
}
