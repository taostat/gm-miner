//! The plaintext deploy env file: what `phala deploy` reads, where it lives
//! while it runs, and that nothing of it is left once `deploy` returns.
//!
//! Runs the real `RealPhalaClient::deploy` against a fake `phala` on `PATH`.
//! This binary holds a single test because it sets the process `PATH`.

#![cfg(unix)]
#![expect(clippy::expect_used, reason = "test fixture setup must succeed")]

use std::os::unix::fs::PermissionsExt as _;

use gm_miner_cli::config::ProviderKeys;
use gm_miner_cli::deploy::{PhalaClient as _, PhalaDeployOptions, RealPhalaClient};

/// The fake `phala`: on `deploy`, logs the `--env` path, a marker if the file
/// holds the node secret, and the file's and its directory's permissions,
/// then succeeds or fails as `$TEST_DEPLOY` says. The name lookup returns the
/// created app ID, and the subsequent `cvms get` returns its hashes/endpoint.
const FAKE_PHALA: &str = r#"#!/bin/sh
case "$1" in
  deploy)
    env=""; prev=""
    for arg in "$@"; do
      [ "$prev" = "--env" ] && env="$arg"
      prev="$arg"
    done
    printf '%s\n' "$env" > "$TEST_LOG"
    grep -q 'GM_NODE_SECRET=staged-node-secret' "$env" && echo has-secret >> "$TEST_LOG"
    ls -l "$env" | cut -c1-10 >> "$TEST_LOG"
    ls -ld "$(dirname "$env")" | cut -c1-10 >> "$TEST_LOG"
    [ "$TEST_DEPLOY" = ok ] || { echo 'deploy refused' >&2; exit 1; }
    exit 0;;
  cvms)
    case "$2" in
      list) printf '%s\n' '{"success":true,"page":1,"totalPages":1,"items":[{"name":"gm-miner-1","app_id":"abc"}]}';;
      get) printf '%s\n' '{"app_id":"abc","compose_hash":"aa","os":{"os_image_hash":"bb"},"endpoints":[{"app":"https://abc-8080.dstack-prod5.phala.network"}]}';;
    esac;;
esac
"#;

#[test]
fn the_env_file_is_private_while_phala_reads_it_and_gone_afterwards() {
    let bin_dir = tempfile::tempdir().expect("fake phala directory");
    let phala = bin_dir.path().join("phala");
    std::fs::write(&phala, FAKE_PHALA).expect("write fake phala");
    std::fs::set_permissions(&phala, std::fs::Permissions::from_mode(0o755))
        .expect("make fake phala executable");
    let log = bin_dir.path().join("log");
    std::env::set_var(
        "PATH",
        format!("{}:/bin:/usr/bin", bin_dir.path().display()),
    );
    std::env::set_var("TEST_LOG", &log);

    let keys = ProviderKeys {
        anthropic: Some("sk-ant-staged".to_owned()),
        ..ProviderKeys::default()
    };
    for outcome in ["ok", "fail"] {
        std::env::set_var("TEST_DEPLOY", outcome);
        let project = tempfile::tempdir().expect("project directory");
        let client = RealPhalaClient::new(
            "gm-miner-1",
            project.path().to_owned(),
            "tdx.medium",
            "40G",
            "dstack-0.6.5",
        );
        let mut saved_app_id = None;
        let mut on_cvm_created = |app_id: &str| {
            saved_app_id = Some(app_id.to_owned());
            Ok(())
        };
        let result = client.deploy(
            "kms",
            "services: {}\n",
            &keys,
            PhalaDeployOptions {
                node_secret: "staged-node-secret",
                registry_creds: None,
                boot_timeout_secs: 5,
                on_cvm_created: &mut on_cvm_created,
            },
        );
        assert_eq!(result.is_ok(), outcome == "ok", "{outcome}: {result:?}");
        let expected_saved = (outcome == "ok").then_some("abc");
        assert_eq!(saved_app_id.as_deref(), expected_saved, "{outcome}");
        if outcome == "fail" {
            assert!(
                result
                    .as_ref()
                    .err()
                    .is_some_and(|error| error.to_string().contains("deploy refused")),
                "a failed deploy keeps phala's error"
            );
        }

        let logged = std::fs::read_to_string(&log).expect("phala deploy ran");
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(
            lines[1..],
            ["has-secret", "-rw-------", "drwx------"],
            "{outcome}: phala must read the secrets from a private file"
        );
        let env_path = std::path::Path::new(lines[0]);
        assert!(!env_path.starts_with(project.path()), "{outcome}: {logged}");
        assert!(
            !env_path.exists(),
            "{outcome}: the env file outlived deploy"
        );
        assert!(
            !env_path.parent().expect("env dir").exists(),
            "{outcome}: the env directory outlived deploy"
        );
        assert!(!project.path().join(".env").exists());
        assert!(project.path().join("docker-compose.yaml").exists());
    }
}
