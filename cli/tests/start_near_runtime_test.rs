#![cfg(unix)]
#![expect(
    clippy::expect_used,
    reason = "integration tests intentionally fail hard on unexpected command output"
)]

mod common;

use common::{executable, write_test_env};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cli crate must live under repo root")
        .to_owned()
}

fn run_start(
    preflight_exit: u8,
    runtime_exit: Option<u8>,
    envoy_exit: Option<u8>,
) -> (Output, PathBuf) {
    let temp = tempfile::tempdir().expect("temp runtime");
    let root = temp.keep();
    let bin = root.join("bin");
    let markers = root.join("markers");
    fs::create_dir_all(&bin).expect("create mock bin");
    fs::create_dir_all(&markers).expect("create marker dir");

    executable(&bin.join("gm-miner-ratls"), "#!/usr/bin/env bash\nexit 0\n");
    executable(
        &bin.join("gm-miner-attestd"),
        r#"#!/usr/bin/env bash
if [[ "${1:-}" == "--verify-azure-once" ]]; then exit 0; fi
if [[ "${1:-}" == "--check-ready" ]]; then
  [[ -e "${GM_TEST_MARKERS}/ready" ]]
  exit $?
fi
touch "${GM_TEST_MARKERS}/attestd"
touch "${GM_TEST_MARKERS}/ready"
exec sleep 30
"#,
    );
    executable(
        &bin.join("gm-near-verify-proxy"),
        r#"#!/usr/bin/env bash
if [[ "${1:-}" == "--verify-once" ]]; then
  touch "${GM_TEST_MARKERS}/near-preflight"
  exit "${GM_TEST_PREFLIGHT_EXIT}"
fi
touch "${GM_TEST_MARKERS}/near-runtime"
if [[ -n "${GM_TEST_RUNTIME_EXIT:-}" ]]; then
  exit "${GM_TEST_RUNTIME_EXIT}"
fi
exec sleep 30
"#,
    );
    executable(
        &bin.join("envoy"),
        r#"#!/usr/bin/env bash
# The entrypoint starts these child processes before Envoy but deliberately
# does not wait for the optional NEAR proxy's socket to become ready. Let both
# mock children run before this test Envoy exits, so the assertions below do
# not depend on the host scheduler's child-process timing.
for _ in $(seq 1 100); do
  if [[ -e "${GM_TEST_MARKERS}/near-runtime" && -e "${GM_TEST_MARKERS}/attestd" ]]; then
    break
  fi
  sleep 0.01
done
touch "${GM_TEST_MARKERS}/envoy"
if [[ -n "${GM_TEST_ENVOY_EXIT:-}" ]]; then
  exit "${GM_TEST_ENVOY_EXIT}"
fi
exec sleep 30
"#,
    );

    let mut settings = vec![
        ("GM_TEST_MARKERS", markers.display().to_string()),
        ("GM_TEST_PREFLIGHT_EXIT", preflight_exit.to_string()),
    ];
    if let Some(exit) = runtime_exit {
        settings.push(("GM_TEST_RUNTIME_EXIT", exit.to_string()));
    }
    if let Some(exit) = envoy_exit {
        settings.push(("GM_TEST_ENVOY_EXIT", exit.to_string()));
    }
    write_test_env(&bin, &settings);

    let rendered = root.join("envoy.yaml");
    let mut command = Command::new("bash");
    command
        .arg(repo_root().join("image/start.sh"))
        .env_clear()
        .env("PATH", format!("{}:/bin:/usr/bin", bin.display()))
        .env("GM_ENVOY_TEMPLATE_DIR", repo_root().join("image/envoy"))
        .env("GM_RENDERED_CONFIG", rendered)
        .env("GMCLI_BIN", env!("CARGO_BIN_EXE_gmcli"))
        .env("GM_NETWORK", "testnet")
        .env("GM_NODE_SECRET", "test-node-secret-0001")
        .env("ANTHROPIC_UPSTREAM", "foundry")
        .env(
            "AZURE_FOUNDRY_ENDPOINT",
            "https://acct.services.ai.azure.com",
        )
        .env("AZURE_FOUNDRY_API_KEY", "anthropic-key")
        .env("NEAR_API_KEY", "test-key");
    let output = command.output().expect("run start.sh with mocked services");
    (output, markers)
}

#[test]
fn failed_near_target_does_not_prevent_other_models_from_starting() {
    let (output, markers) = run_start(42, None, Some(17));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(17), "{stderr}");
    assert!(!markers.join("near-preflight").exists());
    assert!(markers.join("near-runtime").exists());
    assert!(markers.join("attestd").exists());
    assert!(markers.join("envoy").exists());
}

#[test]
fn envoy_starts_after_near_runtime_start() {
    let (output, markers) = run_start(0, None, Some(17));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(17), "{stderr}");
    assert!(!markers.join("near-preflight").exists());
    assert!(markers.join("near-runtime").exists());
    assert!(markers.join("attestd").exists());
    assert!(markers.join("envoy").exists());
}

#[test]
fn near_proxy_exit_brings_down_the_container() {
    let (output, markers) = run_start(0, Some(23), None);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(23), "{stderr}");
    assert!(markers.join("near-runtime").exists());
    assert!(
        stderr.contains("NEAR verification proxy exited"),
        "{stderr}"
    );
}
