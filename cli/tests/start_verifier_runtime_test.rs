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
use std::time::{Duration, Instant};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cli crate must live under repo root")
        .to_owned()
}

/// A service mock: records its start and its SIGTERM. The forwarder also
/// records the names of the variables start.sh passed it. With
/// `GM_TEST_<NAME>_EXIT` set it exits with that status once the other
/// services are up, except for the forwarder which exits immediately;
/// otherwise it runs until terminated.
fn service(name: &str) -> String {
    format!(
        r#"#!/usr/bin/env bash
if [[ "{name}" == gm-anthropic-forwarder && "${{1:-}}" == --check-ready ]]; then
  touch "${{GM_TEST_MARKERS}}/forwarder-probed"
  exit 1
fi
if [[ "{name}" == gm-miner-attestd && "${{1:-}}" == --verify-azure-once ]]; then
  exit 0
fi
if [[ "{name}" == gm-miner-attestd && "${{1:-}}" == --check-ready ]]; then
  [[ -e "${{GM_TEST_MARKERS}}/{name}-active" ]] || exit 1
  exit 0
fi
if [[ "{name}" == gm-anthropic-forwarder ]]; then
  # Skip the mock's own settings and the variables bash sets itself.
  for var in $(compgen -e); do
    case "$var" in GM_TEST_*|PWD|SHLVL|OLDPWD|_) ;; *) printf '%s\n' "$var" ;; esac
  done > "${{GM_TEST_MARKERS}}/{name}-env"
fi
sleeper=""
trap 'touch "${{GM_TEST_MARKERS}}/{name}-term"; rm -f "${{GM_TEST_MARKERS}}/{name}-active"; [[ -n "$sleeper" ]] && kill "$sleeper"; exit 0' TERM INT
touch "${{GM_TEST_MARKERS}}/{name}"
touch "${{GM_TEST_MARKERS}}/{name}-active"
printf 'start\n' >> "${{GM_TEST_MARKERS}}/{name}-starts"
exit_var="GM_TEST_{upper}_EXIT"
if [[ -n "${{!exit_var:-}}" && ! -e "${{GM_TEST_MARKERS}}/{name}-exited-once" ]]; then
  touch "${{GM_TEST_MARKERS}}/{name}-exited-once"
  rm -f "${{GM_TEST_MARKERS}}/{name}-active"
  # Keep regular supervised children alive until their peers are up.
  if [[ "{name}" != gm-anthropic-forwarder ]]; then
    for peer in gm-miner-attestd envoy; do
      for _ in $(seq 200); do
        [[ -e "${{GM_TEST_MARKERS}}/${{peer}}" ]] && break
        sleep 0.05
      done
    done
  fi
  exit "${{!exit_var}}"
fi
sleep 30 </dev/null >/dev/null 2>&1 &
sleeper=$!
wait
"#,
        upper = name.to_ascii_uppercase().replace('-', "_"),
    )
}

struct Runtime {
    markers: PathBuf,
    command: Command,
}

fn runtime(keys: &[(&str, &str)], exits: &[(&str, u8)]) -> Runtime {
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
        "gm-anthropic-forwarder",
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
    let mut settings = vec![("GM_TEST_MARKERS", markers.display().to_string())];
    settings.extend(
        exit_vars
            .iter()
            .map(|(name, value)| (name.as_str(), value.clone())),
    );
    write_test_env(&bin, &settings);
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

fn wait_for_starts(markers: &Path, name: &str, count: usize) {
    let path = markers.join(format!("{name}-starts"));
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let starts = fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .count();
        if starts >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{name} started {starts} times, wanted {count}"
        );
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
const PROXIES: [(&str, &str, &str); 2] = [
    ("CHUTES_API_KEY", "gm-chutes-verify-proxy", "Chutes"),
    ("KUBETEE_API_KEY", "gm-kubetee-verify-proxy", "KubeTEE"),
];

#[test]
fn a_key_starts_its_verification_proxy_under_supervision() {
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
    assert!(
        !runtime.markers.join("gm-anthropic-forwarder").exists(),
        "forwarder started without ANTHROPIC_API_KEY"
    );
}

#[test]
fn a_proxy_exit_brings_down_the_container_and_names_it() {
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
fn direct_forwarder_exit_restarts_without_stopping_the_container() {
    for status in [0, 23] {
        let mut runtime = runtime(
            &[("ANTHROPIC_API_KEY", "anthropic-key")],
            &[("gm-anthropic-forwarder", status)],
        );
        let mut child = runtime
            .command
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start start.sh");
        wait_for_starts(&runtime.markers, "gm-anthropic-forwarder", 2);
        wait_for(&runtime.markers, "envoy");
        assert!(
            child.try_wait().expect("check start.sh").is_none(),
            "container exited after forwarder status {status}"
        );

        let output = terminate(child);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "Anthropic direct forwarder exited (status {status}); restarting in 1s"
            )),
            "{stderr}"
        );
        assert!(runtime.markers.join("gm-anthropic-forwarder-term").exists());
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(
            fs::read_to_string(runtime.markers.join("gm-anthropic-forwarder-starts"))
                .expect("forwarder starts")
                .lines()
                .count(),
            2,
            "forwarder restarted after TERM"
        );
    }
}

#[test]
fn direct_forwarder_starts_with_an_empty_environment() {
    let mut runtime = runtime(&[("ANTHROPIC_API_KEY", "anthropic-key")], &[]);
    let child = runtime
        .command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start start.sh");
    wait_for(&runtime.markers, "gm-anthropic-forwarder");
    let output = terminate(child);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let inherited = fs::read_to_string(runtime.markers.join("gm-anthropic-forwarder-env"))
        .expect("forwarder environment");
    assert_eq!(inherited, "", "forwarder inherited variables; {stderr}");
}

#[test]
fn envoy_starts_without_probing_the_forwarder_and_term_stops_backoff() {
    let mut runtime = runtime(
        &[("ANTHROPIC_API_KEY", "anthropic-key")],
        &[("gm-anthropic-forwarder", 23)],
    );
    // Hold the first backoff until TERM, independent of host scheduling.
    executable(
        &runtime.markers.with_file_name("bin").join("sleep"),
        r#"#!/usr/bin/env bash
if [[ "$1" != 1 ]]; then exec /bin/sleep "$@"; fi
trap 'touch "${GM_TEST_MARKERS}/backoff-term"; exit 0' TERM
touch "${GM_TEST_MARKERS}/backoff"
for _ in $(seq 200); do /bin/sleep 0.05; done
"#,
    );
    let child = runtime
        .command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start start.sh");
    wait_for(&runtime.markers, "envoy");
    wait_for(&runtime.markers, "backoff");
    let output = terminate(child);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        !runtime.markers.join("forwarder-probed").exists(),
        "{stderr}"
    );
    assert!(runtime.markers.join("envoy-term").exists(), "{stderr}");
    assert!(runtime.markers.join("backoff-term").exists(), "{stderr}");
    assert_eq!(
        fs::read_to_string(runtime.markers.join("gm-anthropic-forwarder-starts"))
            .expect("forwarder starts")
            .lines()
            .count(),
        1,
        "forwarder restarted during shutdown"
    );
}

#[test]
fn non_direct_anthropic_does_not_start_forwarder() {
    let mut runtime = runtime(
        &[
            ("ANTHROPIC_API_KEY", "unused-anthropic-key"),
            ("ANTHROPIC_UPSTREAM", "foundry"),
            (
                "AZURE_FOUNDRY_ENDPOINT",
                "https://acct.services.ai.azure.com",
            ),
            ("AZURE_FOUNDRY_API_KEY", "foundry-key"),
            ("GM_NODE_SECRET", "test-node-secret-0001"),
        ],
        &[("envoy", 17)],
    );
    let output = run(&mut runtime);
    assert_eq!(output.status.code(), Some(17));
    assert!(runtime.markers.join("envoy").exists());
    assert!(
        !runtime.markers.join("gm-anthropic-forwarder").exists(),
        "forwarder started for a non-direct upstream"
    );
}

#[test]
fn sigterm_stops_every_proxy_with_every_other_service() {
    let mut runtime = runtime(
        &[
            ("CHUTES_API_KEY", "chutes-key"),
            ("KUBETEE_API_KEY", "kubetee-key"),
            ("ANTHROPIC_API_KEY", "anthropic-key"),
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
        "gm-anthropic-forwarder",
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
    assert_eq!(
        fs::read_to_string(runtime.markers.join("gm-anthropic-forwarder-starts"))
            .expect("forwarder starts")
            .lines()
            .count(),
        1,
        "forwarder loop restarted after TERM"
    );
}
