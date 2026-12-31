//! Run the real CLI against private local configs and Hippius CLI doubles.
#![cfg(all(unix, hippius_preview))]
#![expect(clippy::expect_used, reason = "test fixture setup must succeed")]

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::Path,
    process::{Command, Output},
};

use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const IMAGE: &str = "ghcr.io/taostat/gm-miner@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn fixture() -> TempDir {
    let dir = tempdir().expect("isolated config");
    write_config(
        dir.path(),
        &json!({
            "active_network": "testnet",
            "networks": {"testnet": {"workers":[{
                "worker_id":"phala-worker", "app_name":"legacy", "app_id":"cvm-1",
                "node_secret":"old-private-key"
            }]}},
            "provider_keys":{"openai":"provider-private-value"},
            "phala_api_key":"phala-private-value"
        }),
    );
    dir
}

fn write_config(dir: &Path, config: &Value) {
    fs::write(dir.join("config.json"), config.to_string()).expect("write fixture");
}

fn config(dir: &Path) -> Value {
    serde_json::from_slice(&fs::read(dir.join("config.json")).expect("read config")).expect("parse")
}

// A failed assert_eq! on the config would dump the worker's entire private key.
fn unchanged(dir: &Path, expected: &Value) {
    let matches = config(dir) == *expected;
    assert!(matches, "the local config unexpectedly changed");
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gmcli"))
        .env_clear()
        .env("HOME", dir)
        .env("GMCLI_CONFIG_DIR", dir)
        .env("PATH", dir)
        .env("PHALA_API_KEY", "phala-private-value")
        .env("OPENAI_API_KEY", "provider-private-value")
        .env("HIPPIUS_TOKEN", "hippius-private-value")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run gmcli")
}

fn output(result: &Output, success: bool) -> String {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    for private in [
        "PRIVATE KEY",
        "old-private-key",
        "provider-private-value",
        "phala-private-value",
        "hippius-private-value",
        "untrusted-text",
    ] {
        assert!(!text.contains(private), "sensitive output");
    }
    assert_eq!(result.status.success(), success, "{text}");
    text
}

fn prepare(dir: &Path, name: &str) -> Output {
    run(
        dir,
        &[
            "worker",
            "add",
            "--cloud",
            "hippius",
            "--app-name",
            name,
            "--prepare-only",
            "--image-ref",
            IMAGE,
            "--secret-name",
            "OPENAI_API_KEY",
            "--dist-dir",
            name,
        ],
    )
}

fn hipc(dir: &Path, script: &str) {
    let path = dir.join("hipc");
    fs::write(
        &path,
        format!(
            r#"#!/bin/sh
[ -z "$PHALA_API_KEY$OPENAI_API_KEY" ] || exit 33
if [ "$*" = "--version" ]; then
    [ -z "$HIPPIUS_TOKEN" ] || exit 34
    case "$0" in
      */hippius) echo "hippius 0.29.0" ;;
      */hipc) echo "hipc 0.25.1" ;;
    esac
    exit 0
fi
{script}
"#
        ),
    )
    .expect("fake hipc");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("make executable");
}

#[test]
fn renamed_cli_is_preferred_and_failure_never_retries_with_legacy_credentials() {
    let dir = fixture();
    let dir = dir.path();
    hipc(
        dir,
        r#"[ "$*" = "--json --no-input compute app-engine get" ] || exit 1
echo '{"enabled":false,"reason":"not-available"}'"#,
    );
    fs::rename(dir.join("hipc"), dir.join("hippius")).expect("renamed CLI");
    let args = ["doctor", "--cloud", "hippius"];
    assert!(output(&run(dir, &args), false).contains("not-available"));
    hipc(dir, ": >legacy-called; exit 99");
    assert!(output(&run(dir, &args), false).contains("not-available"));
    fs::write(
        dir.join("hippius"),
        "#!/bin/sh\necho untrusted-text >&2\nexit 1\n",
    )
    .expect("failed CLI");
    assert!(output(&run(dir, &args), false).contains("failed"));
    fs::write(
        dir.join("hippius"),
        "#!/bin/sh\n[ -z \"$HIPPIUS_TOKEN\" ] || : >leak\necho hippius 0.2.1\n",
    )
    .expect("unrelated package");
    assert!(output(&run(dir, &args), false).contains("Unsupported Hippius CLI"));
    assert!(!dir.join("leak").exists());
    assert!(!dir.join("legacy-called").exists());
}

#[test]
fn empty_path_component_selects_the_same_binary_for_version_and_reads() {
    let dir = fixture();
    hipc(
        dir.path(),
        r#"[ "$HIPPIUS_TOKEN" = "hippius-private-value" ] || exit 35
case "$0" in /*) echo '{"enabled":false,"reason":"not-available"}' ;; *) exit 36 ;; esac"#,
    );
    let result = Command::new(env!("CARGO_BIN_EXE_gmcli"))
        .env_clear()
        .env("HOME", dir.path())
        .env("GMCLI_CONFIG_DIR", dir.path())
        .env("PATH", ":missing")
        .env("HIPPIUS_TOKEN", "hippius-private-value")
        .current_dir(dir.path())
        .args(["doctor", "--cloud", "hippius"])
        .output()
        .expect("run gmcli");
    assert!(output(&result, false).contains("not-available"));
}

#[test]
fn legacy_and_hippius_coexist_without_replacing_primary_or_sharing_keys() {
    let dir = fixture();
    let dir = dir.path();
    output(&prepare(dir, "hip-1"), true);
    output(&prepare(dir, "hip-2"), true);
    let cfg = config(dir);
    let entry = &cfg["networks"]["testnet"];
    assert_eq!(entry["workers"][0]["node_secret"], "old-private-key");
    let plans = &entry["hippius_workers"];
    assert!(
        plans[0]["node_secret"] != plans[1]["node_secret"]
            && plans[0]["owner_pem"] != plans[1]["owner_pem"]
    );
    assert_eq!(plans[0]["pending"]["operation"], "prepared");
    let mode = fs::metadata(dir.join("config.json"))
        .expect("metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let list = output(&run(dir, &["worker", "list", "--local"]), true);
    for marker in [
        "Phala Intel TDX",
        "legacy",
        "Hippius AMD SEV-SNP",
        "hip-1",
        "hip-2",
        "prepared locally",
    ] {
        assert!(list.contains(marker));
    }
    let file = fs::read_to_string(dir.join("hip-1/hippius-compose.yaml")).expect("candidate");
    for secret in ["node_secret", "owner_pem"] {
        let value = plans[0][secret].as_str().expect("local secret");
        assert!(!file.contains(value) && !list.contains(value));
    }
    assert!(!file.contains("provider-private-value"));
    assert!(file.contains("GM_NETWORK: \"testnet\""));
    assert!(output(&prepare(dir, "hip-1"), false).contains("worker resume"));
    assert!(output(&prepare(dir, "legacy"), false).contains("Phala"));
    for id in ["phala-worker", "cvm-1"] {
        assert!(output(&prepare(dir, id), false).contains("already in use"));
    }
    assert!(output(&run(dir, &["deploy", "--app-name", "hip-1"]), false).contains("Refusing Phala"));
    assert!(
        output(&run(dir, &["register-image", "--app-id", "hip-1"]), false)
            .contains("Refusing Phala")
    );
    unchanged(dir, &cfg);
}

#[test]
fn resume_reproduces_bytes_and_refuses_changed_state_or_overwrite() {
    let dir = fixture();
    let dir = dir.path();
    output(&prepare(dir, "worker-one"), true);
    let cfg = config(dir);
    let args = ["worker", "resume", "worker-one", "--dist-dir", "second"];
    output(&run(dir, &args), true);
    let file =
        |folder: &str| fs::read(dir.join(folder).join("hippius-compose.yaml")).expect("compose");
    assert_eq!(file("worker-one"), file("second"));
    assert!(output(&run(dir, &args), false).contains("fresh --dist-dir"));
    unchanged(dir, &cfg);
    for key in ["compose_sha256", "owner_pem", "owner_public_hex", "image"] {
        let mut changed = cfg.clone();
        changed["networks"]["testnet"]["hippius_workers"][0][key] = json!("untrusted-text");
        write_config(dir, &changed);
        output(&run(dir, &["worker", "resume", "worker-one"]), false);
    }
    write_config(dir, &cfg);
    assert!(output(
        &run(
            dir,
            &["--network", "mainnet", "worker", "resume", "worker-one"]
        ),
        false
    )
    .contains("No Hippius plan"));
}

#[test]
fn unlinked_plan_requires_explicit_discard_and_leaves_phala_alone() {
    let dir = fixture();
    let dir = dir.path();
    output(&prepare(dir, "hip"), true);
    let before = config(dir);
    assert!(output(&run(dir, &["worker", "remove", "hip"]), false).contains("--keep-cvm"));
    unchanged(dir, &before);
    output(&run(dir, &["worker", "remove", "hip", "--keep-cvm"]), true);
    let after = config(dir);
    assert!(after["networks"]["testnet"]["hippius_workers"].is_null());
    assert_eq!(
        after["networks"]["testnet"]["workers"],
        before["networks"]["testnet"]["workers"]
    );
}

#[tokio::test]
async fn recovery_protects_the_owner_key_before_a_failing_runtime_check() {
    let dir = fixture();
    let dir = dir.path();
    let _registry = registry(dir, 1).await;
    output(&prepare(dir, "hip"), true);
    let mut linked = config(dir);
    let plan = &mut linked["networks"]["testnet"]["hippius_workers"][0];
    plan["pending"] = json!({"operation":"verify_guest","vm_id":"vm-1"});
    let script = r#"case "$*" in
"--json --no-input compute app-engine apps get vm-1") echo '{"vm_id":"vm-1","name":"hip","compose_sha256":"DIGEST"}' ;;
"--json --no-input compute app-engine apps runtime vm-1")
    while read -r line; do
        case "$line" in *'"vm-1"'*) : >runtime-saw-link ;; esac
    done <config.json
    [ -f runtime-ready ] || { echo untrusted-text >&2; exit 1; }
    echo '{"evidence_state":"starting"}' ;;
*) exit 42 ;;
esac"#
        .replace("DIGEST", plan["compose_sha256"].as_str().expect("digest"));
    hipc(dir, &script);
    let first = run(dir, &["worker", "resume", "hip", "--vm-id", "vm-1"]);
    assert!(dir.join("runtime-saw-link").exists());
    unchanged(dir, &linked);
    for result in [first, run(dir, &["worker", "resume", "hip"])] {
        let warning = output(&result, true);
        assert!(warning.contains("VM vm-1 linked") && warning.contains("health unverified"));
        assert!(warning.contains("gmcli worker resume hip") && warning.contains("No secrets sent"));
    }
    let list = output(&run(dir, &["worker", "list"]), true);
    assert!(list.contains("vm-1") && list.contains("VM check failed"));
    assert!(list.contains("needs fresh verification") && list.contains("Phala / Intel TDX"));
    for id in ["hip", "vm-1"] {
        assert!(
            output(&run(dir, &["worker", "remove", id, "--keep-cvm"]), false).contains("Preserve")
        );
    }
    fs::write(dir.join("runtime-ready"), "").expect("restore runtime");
    let retry = output(&run(dir, &["worker", "resume", "hip"]), true);
    assert!(retry.contains("starting (unverified runtime report)"));
    unchanged(dir, &linked);
}

#[tokio::test]
async fn read_only_recovery_refuses_mismatched_apps_id_changes_and_deletion() {
    let dir = fixture();
    let dir = dir.path();
    let _registry = registry(dir, 1).await;
    output(&prepare(dir, "hip"), true);
    let before = config(dir);
    let digest = before["networks"]["testnet"]["hippius_workers"][0]["compose_sha256"]
        .as_str()
        .expect("digest");
    let script = r#"case "$*" in
"--json --no-input compute app-engine apps get vm-1") echo '{"vm_id":"vm-1","name":"hip","compose_sha256":"DIGEST"}' ;;
"--json --no-input compute app-engine apps runtime vm-1") echo '{"evidence_state":"awaiting-secrets"}' ;;
*) exit 42 ;;
esac"#;
    let resume = ["worker", "resume", "hip", "--vm-id", "vm-1"];
    hipc(dir, script);
    assert!(output(&run(dir, &resume), false).contains("differs"));
    unchanged(dir, &before);
    hipc(dir, &script.replace("DIGEST", digest));
    fs::rename(dir.join("hipc"), dir.join("hippius")).expect("renamed CLI");
    assert!(output(&run(dir, &resume), true).contains("awaiting-secrets"));
    let linked = config(dir);
    assert_eq!(
        linked["networks"]["testnet"]["hippius_workers"][0]["pending"]["vm_id"],
        "vm-1"
    );
    output(&run(dir, &["worker", "resume", "hip"]), true);
    let local = output(&run(dir, &["worker", "list", "--local"]), true);
    assert!(local.contains("health unchecked") && !local.contains("awaiting-secrets"));
    let live = output(&run(dir, &["worker", "list"]), true);
    assert!(live.contains("awaiting-secrets (unverified runtime report)"));
    assert!(live.contains("Phala / Intel TDX") && live.contains("active"));
    fs::rename(dir.join("hippius"), dir.join("hipc")).expect("legacy CLI");
    hipc(dir, "exit 1");
    let fallback = output(&run(dir, &["worker", "list"]), true);
    assert!(fallback.contains("VM check failed") && fallback.contains("Phala / Intel TDX"));
    assert!(output(
        &run(dir, &["worker", "resume", "hip", "--vm-id", "vm-2"]),
        false
    )
    .contains("Refusing"));
    for id in ["hip", "vm-1"] {
        assert!(
            output(&run(dir, &["worker", "remove", id, "--keep-cvm"]), false).contains("Preserve")
        );
        assert!(output(&run(dir, &["worker", "remove", id]), false).contains("Preserve"));
    }
    unchanged(dir, &linked);
}

fn onboard(dir: &Path) -> String {
    let before = config(dir);
    hipc(
        dir,
        r#"[ "$*" = "--json --no-input compute app-engine get" ] || exit 1
echo '{"enabled":false,"reason":"not-available"}'"#,
    );
    let text = output(
        &run(dir, &["init", "--cloud", "hippius", "--region", "fr"]),
        false,
    );
    assert!(text.contains("not-available"));
    unchanged(dir, &before);
    text
}

#[test]
fn onboarding_resumes_the_selected_networks_plans_even_at_capacity() {
    let dir = fixture();
    let dir = dir.path();
    output(&prepare(dir, "testnet-only"), true);
    let mut cfg = config(dir);
    cfg["active_network"] = json!("mainnet");
    write_config(dir, &cfg);
    let fresh = onboard(dir);
    assert!(fresh.contains(
        "gmcli --network mainnet deploy --cloud hippius --region FR --app-name miner-hip-01 "
    ));
    assert!(!fresh.contains("testnet-only"));
    output(
        &run(
            dir,
            &[
                "deploy",
                "--cloud",
                "hippius",
                "--app-name",
                "my-primary",
                "--prepare-only",
                "--image-ref",
                IMAGE,
                "--secret-name",
                "OPENAI_API_KEY",
            ],
        ),
        true,
    );
    let rerun = onboard(dir);
    let primary = "gmcli --network mainnet worker resume my-primary";
    assert!(rerun.lines().any(|line| line == primary));
    assert!(!rerun.contains("--prepare-only"));
    for i in 1..16 {
        output(&prepare(dir, &format!("extra-{i}")), true);
    }
    let full = onboard(dir);
    assert!(full.lines().any(|line| line == primary));
    assert!(!full.contains("--prepare-only") && !full.contains("testnet-only"));
    assert_eq!(
        full.matches("gmcli --network mainnet worker resume ")
            .count(),
        16
    );
    for i in 1..16 {
        let expected = format!("gmcli --network mainnet worker resume extra-{i}");
        assert!(full.lines().any(|line| line == expected));
    }
}

#[test]
fn onboarding_skips_all_phala_handles_when_suggesting_a_new_plan() {
    let dir = fixture();
    let dir = dir.path();
    let mut cfg = config(dir);
    let worker = &mut cfg["networks"]["testnet"]["workers"][0];
    worker["app_name"] = json!("miner-hip-01");
    worker["app_id"] = json!("miner-hip-02");
    worker["worker_id"] = json!("miner-hip-03");
    write_config(dir, &cfg);
    let first = onboard(dir);
    assert!(first.contains(
        "gmcli --network testnet worker add --cloud hippius --region FR --app-name miner-hip-04 "
    ));
    output(&prepare(dir, "miner-hip-04"), true);
    let rerun = onboard(dir);
    assert!(rerun
        .lines()
        .any(|line| line == "gmcli --network testnet worker resume miner-hip-04"));
    assert!(!rerun.contains("--prepare-only"));
}

#[test]
fn all_hippius_entry_points_fail_closed_without_phala_or_registry_side_effects() {
    let dir = fixture();
    let dir = dir.path();
    hipc(
        dir,
        r#"[ "$*" = "--json --no-input compute app-engine get" ] || exit 1
echo '{"enabled":false,"reason":"not-available","private":"untrusted-text"}'"#,
    );
    let before = config(dir);
    for args in [
        &["doctor", "--cloud", "hippius"][..],
        &["init", "--cloud", "hippius", "--yes"],
        &["deploy", "--cloud", "hippius", "--yes"],
        &[
            "worker",
            "add",
            "--cloud",
            "hippius",
            "--app-name",
            "new-hip",
            "--yes",
        ],
    ] {
        assert!(output(&run(dir, args), false).contains("not-available"));
    }
    for args in [
        &[
            "deploy",
            "--cloud",
            "hippius",
            "--kms-contract-id",
            "forbidden",
        ][..],
        &["deploy", "--cloud", "invalid"],
        &["deploy", "--prepare-only"],
        &[
            "worker",
            "add",
            "--cloud",
            "hippius",
            "--prepare-only",
            "--image-ref",
            IMAGE,
            "--secret-name",
            "GM_NODE_SECRET",
        ],
        &[
            "worker",
            "add",
            "--cloud",
            "hippius",
            "--app-name",
            "../bad",
        ],
    ] {
        output(&run(dir, args), false);
    }
    unchanged(dir, &before);
}

#[test]
fn stale_phala_records_do_not_consume_offline_plan_capacity() {
    let dir = fixture();
    let dir = dir.path();
    let mut before = config(dir);
    let args = [
        "deploy",
        "--cloud",
        "hippius",
        "--prepare-only",
        "--image-ref",
        IMAGE,
        "--secret-name",
        "GOOGLE_API_KEY",
    ];
    assert!(output(&run(dir, &args), false).contains("first worker"));
    before["networks"]["testnet"]["workers"] = Value::Array(
        (0..16)
            .map(|i| {
                json!({
                    "worker_id":format!("w-{i}"), "app_id":format!("id-{i}"),
                    "app_name":format!("app-{i}"), "node_secret":"old-private-key"
                })
            })
            .collect(),
    );
    write_config(dir, &before);
    for i in 0..16 {
        output(&prepare(dir, &format!("hip-{i}")), true);
    }
    let prepared = config(dir);
    assert_eq!(
        prepared["networks"]["testnet"]["workers"],
        before["networks"]["testnet"]["workers"]
    );
    assert!(output(&prepare(dir, "extra"), false).contains("limit of 16"));
    unchanged(dir, &prepared);
}

async fn registry(dir: &Path, count: usize) -> MockServer {
    let server = MockServer::start().await;
    let mut before = config(dir);
    let entry = &mut before["networks"]["testnet"];
    entry["tokens"] = json!({"access_token":"fake"});
    entry["api_url"] = json!(server.uri());
    write_config(dir, &before);
    let workers = (0..count)
        .map(|id| {
            json!({
                "worker_id":format!("w-{id}"),
                "endpoint":format!("https://app{id}-8080s.dstack-prod5.phala.network"),
                "status":"active"
            })
        })
        .collect::<Vec<_>>();
    for (route, response) in [
        (
            "/miners/me",
            json!({"hotkey":"5HK","status":"active","products":[]}),
        ),
        ("/miners/5HK/workers", json!({"workers":workers})),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .mount(&server)
            .await;
    }
    server
}

#[tokio::test]
async fn reconciliation_previews_and_archives_only_missing_phala_workers() {
    let dir = fixture();
    let dir = dir.path();
    let server = registry(dir, 2).await;
    output(&prepare(dir, "hip"), true);
    let mut before = config(dir);
    let testnet = &mut before["networks"]["testnet"];
    testnet["registered_hotkey"] = json!({"ss58":"5HK","verified":true});
    let workers = testnet["workers"].as_array_mut().expect("workers");
    let mut removed = workers[0].clone();
    removed["provider_slots"] = json!({"openai":["slot-a"]});
    workers[0] = removed.clone();
    for (name, id, cvm) in [
        ("still-live", "w-0", "previous-cvm"),
        ("new-id", "old-id", "app1"),
        ("in-flight", "", "new-cvm"),
    ] {
        workers.push(json!({
            "app_name":name, "worker_id":id, "app_id":cvm, "node_secret":"old-private-key"
        }));
    }
    before["networks"]["mainnet"] = json!({"api_url":null,"workers":[removed]});
    write_config(dir, &before);
    let preview = output(&run(dir, &["worker", "reconcile"]), true);
    assert!(preview.contains("legacy") && preview.contains("--archive-stale 5HK"));
    assert!(
        !preview.contains("still-live")
            && !preview.contains("in-flight")
            && !preview.contains("new-id")
    );
    unchanged(dir, &before);
    let args = ["worker", "reconcile", "--archive-stale", "5HK"];
    assert!(output(&run(dir, &args), true).contains("Archived 1"));
    let mut expected = before;
    expected["networks"]["testnet"]["workers"]
        .as_array_mut()
        .expect("workers")
        .remove(0);
    expected["networks"]["testnet"]["archived_phala_workers"] = json!({"5HK":[removed]});
    unchanged(dir, &expected);
    assert!(output(&run(dir, &args), true).contains("No stale"));
    unchanged(dir, &expected);
    assert!(server
        .received_requests()
        .await
        .expect("requests")
        .iter()
        .all(|r| r.method.as_str() == "GET"));
}

#[tokio::test]
async fn reconciliation_preserves_config_on_mismatch_or_missing_roster() {
    let dir = fixture();
    let dir = dir.path();
    let server = registry(dir, 0).await;
    let mut before = config(dir);
    let args = ["worker", "reconcile", "--archive-stale", "5HK"];
    let wrong = ["worker", "reconcile", "--archive-stale", "other"];
    assert!(output(&run(dir, &wrong), false).contains("Hotkey mismatch"));
    unchanged(dir, &before);
    before["networks"]["testnet"]["registered_hotkey"] = json!({"ss58":"other"});
    write_config(dir, &before);
    assert!(output(&run(dir, &args), false).contains("Hotkey mismatch"));
    unchanged(dir, &before);
    before["networks"]["testnet"]
        .as_object_mut()
        .expect("network")
        .remove("registered_hotkey");
    write_config(dir, &before);
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/miners/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "hotkey":"5HK","status":"active","products":[]
        })))
        .mount(&server)
        .await;
    assert!(output(&run(dir, &args), false).contains("404"));
    unchanged(dir, &before);
}

#[tokio::test]
async fn confirmed_empty_roster_frees_the_primary_and_preserves_its_keys() {
    let dir = fixture();
    let dir = dir.path();
    let _server = registry(dir, 0).await;
    output(
        &run(dir, &["worker", "reconcile", "--archive-stale", "5HK"]),
        true,
    );
    output(
        &run(
            dir,
            &[
                "deploy",
                "--cloud",
                "hippius",
                "--app-name",
                "legacy",
                "--prepare-only",
                "--image-ref",
                IMAGE,
                "--secret-name",
                "OPENAI_API_KEY",
            ],
        ),
        true,
    );
    let cfg = config(dir);
    let entry = &cfg["networks"]["testnet"];
    assert!(entry["workers"].is_null());
    assert_eq!(
        entry["archived_phala_workers"]["5HK"][0]["node_secret"],
        "old-private-key"
    );
    assert_eq!(entry["hippius_workers"][0]["registration"], "first");
    assert_ne!(
        entry["hippius_workers"][0]["node_secret"],
        "old-private-key"
    );
}

#[tokio::test]
async fn live_capacity_stops_default_phala_add_after_kms_and_before_creation() {
    let dir = fixture();
    let dir = dir.path();
    let server = registry(dir, 16).await;
    Mock::given(method("GET"))
        .and(path("/kms-roots"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"roots":[{
            "ca_pubkey":"ca-default","kms_contract_id":"default",
            "is_default":true,"allowed_until":null
        }]})))
        .expect(1)
        .mount(&server)
        .await;
    let before = config(dir);
    let args = ["worker", "add", "--app-name", "fresh", "--yes"];
    assert!(output(&run(dir, &args), false).contains("limit of 16"));
    let requests = server.received_requests().await.expect("recorded requests");
    assert!(requests.iter().all(|request| matches!(
        request.url.path(),
        "/miners/me" | "/miners/5HK/workers" | "/kms-roots"
    )));
    unchanged(dir, &before);
}

#[path = "hippius/rehearsal.rs"]
mod rehearsal;

#[test]
fn resume_waits_for_matching_lease_then_rechecks_the_app_without_writes() {
    let dir = fixture();
    let dir = dir.path();
    output(&prepare(dir, "hip"), true);
    let before = config(dir);
    let digest = before["networks"]["testnet"]["hippius_workers"][0]["compose_sha256"]
        .as_str()
        .expect("digest");
    let script = r#"case "$*" in
"--json --no-input compute app-engine apps get vm-1")
    [ ! -f applied ] || : >rechecked
    if [ -f applied ] && [ -f moved ]; then
        echo '{"vm_id":"vm-1","name":"hip","compose_sha256":"DIGEST","placed_region":"XX"}'
        exit 0
    fi
    echo '{"vm_id":"vm-1","name":"hip","compose_sha256":"DIGEST"}' ;;
"--json --no-input compute vms get vm-1")
    echo '{"vm_id":"vm-1","status":"running","public_ip":"1.1.1.1"}' ;;
"--json --no-input compute public-ip get vm-1")
    if [ -f pending ]; then
        : >applied
        echo '{"public_ip":{"state":"applied","address":"1.1.1.1","applied_at":"2026-01-01T10:00:00Z","network_ready":false}}'
    else
        : >pending
        echo '{"public_ip":null}'
    fi ;;
"--json --no-input compute app-engine apps runtime vm-1")
    [ -f rechecked ] || exit 41
    echo '{"evidence_state":"awaiting-secrets"}' ;;
*) : >unexpected; exit 42 ;;
esac"#.replace("DIGEST",digest);
    hipc(dir, &script);
    let args = ["worker", "resume", "hip", "--vm-id", "vm-1", "--wait-ip"];
    let result = output(&run(dir, &args), true);
    assert!(result.contains("Dedicated IPv4 applied") && result.contains("awaiting-secrets"));
    let linked = config(dir);
    hipc(
        dir,
        &script.replace(r#""address":"1.1.1.1""#, r#""address":"8.8.8.8""#),
    );
    assert!(output(&run(dir, &args), false).contains("conflicting"));
    unchanged(dir, &linked);
    hipc(
        dir,
        &script.replace(
            r#""status":"running""#,
            r#""status":"running","region":"FR","placed_region":"NL""#,
        ),
    );
    assert!(output(&run(dir, &args), false).contains("region"));
    unchanged(dir, &linked);
    fs::remove_file(dir.join("applied")).expect("reset lease");
    fs::write(dir.join("moved"), "").expect("move on recheck");
    hipc(dir, &script);
    assert!(output(&run(dir, &args), false).contains("region"));
    assert!(!dir.join("unexpected").exists());
    unchanged(dir, &linked);
}

fn canary_fixture() -> TempDir {
    use gm_miner_cli::{
        hosting::{CanaryScope, HippiusWorker, Registration},
        network::Network,
    };
    let temp = fixture();
    let dir = temp.path();
    let worker = HippiusWorker::prepare(
        Network::Testnet,
        "hip".into(),
        "NL".into(),
        Registration::Add,
        IMAGE.into(),
        vec!["OPENAI_API_KEY".into()],
    )
    .expect("worker")
    .into_canary(CanaryScope {
        account: "account".into(),
        project: "project".into(),
    })
    .expect("testnet");
    let mut before = config(dir);
    before["networks"]["testnet"]["hippius_workers"] = json!([worker]);
    write_config(dir, &before);
    fs::create_dir_all(dir.join(".config/saygm")).expect("private config");
    fs::write(dir.join(".config/saygm/hippius-provisioning.paused"), "").expect("pause");
    let path = dir.join("hippius");
    fs::write(&path,r#"#!/bin/sh
[ "$*" = --version ] && { echo "hippius 0.33.0"; exit 0; }
[ "$1 $2 $3 $4" = "--json --no-input --api-url https://api.hippius.com" ] || { : >unexpected; exit 42; }
shift 4
case "$*" in
"account get") echo '{"id":"account","selected_project":"project"}';;
"api GET /compute/app-engine/apps/ --all")
 if [ -f ambiguous ]; then echo '[{"name":"hip","vm_id":"vm-1"},{"name":"hip","vm_id":"vm-2"}]'
 elif [ -f badlist ]; then echo '[{"name":"hip","vm_id":"vm-1","region":"NL","placed_region":"FR"}]'
 elif [ -f placedlist ]; then echo '[{"name":"hip","vm_id":"vm-1","placed_region":"NL"}]'
 elif [ -f listed ]; then echo '[{"name":"hip","vm_id":"vm-1","region":"NL"}]'
 else echo '[{"name":"hip","vm_id":"vm-1"}]'; fi ;;
"compute app-engine apps get vm-1")
 if [ -f mismatch ]; then echo '{"name":"hip","vm_id":"vm-1","compose_sha256":"wrong"}'
 elif [ -f badapp ]; then echo '{"name":"hip","vm_id":"vm-1","compose_sha256":"DIGEST","region":"NL","placed_region":"FR"}'
 elif [ -f placedapp ]; then echo '{"name":"hip","vm_id":"vm-1","compose_sha256":"DIGEST","placed_region":"NL"}'
 elif [ -f missingregion ] || [ -f listed ] || [ -f placedlist ] || [ -f placedvm ]; then echo '{"name":"hip","vm_id":"vm-1","compose_sha256":"DIGEST"}'
 else echo '{"name":"hip","vm_id":"vm-1","compose_sha256":"DIGEST","region":"NL"}'; fi ;;
"compute vms get vm-1")
 if [ -f region ]; then echo '{"vm_id":"vm-1","region":"FR","flavor":"small"}'
 elif [ -f badvm ]; then echo '{"vm_id":"vm-1","region":"NL","placed_region":"FR","flavor":"small"}'
 elif [ -f moved ]; then echo '{"vm_id":"vm-1","placed_region":"FR","flavor":"small"}'
 elif [ -f placedvm ]; then echo '{"vm_id":"vm-1","placed_region":"NL","flavor":"small","public_ip_region":"FR"}'
 elif [ -f size ]; then echo '{"vm_id":"vm-1","region":"NL","flavor":"large"}'
 elif [ -f wrongvm ]; then echo '{"vm_id":"vm-2","region":"NL","flavor":"small"}'
 elif [ -f missing ]; then echo '{"vm_id":"vm-1"}'
 else echo '{"vm_id":"vm-1","flavor":"small","public_ip_region":"NL","bandwidth":{"region":"NL"}}'; fi ;;
"compute app-engine apps runtime vm-1") echo '{"evidence_state":"awaiting-secrets"}';;
*) : >unexpected; exit 42;;
esac"#.replace("DIGEST",&worker.compose_sha256)).expect("double");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("executable");
    temp
}

fn resume_canary(dir: &Path, extra: &[&str]) -> Output {
    canary_command(dir)
        .args(["worker", "resume", "hip"])
        .args(extra)
        .output()
        .expect("run")
}

fn canary_command(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gmcli"));
    command
        .env_clear()
        .env("HOME", dir)
        .env("GMCLI_CONFIG_DIR", dir)
        .env("PATH", dir)
        .env("HIPPIUS_ACCOUNT", "account")
        .env("HIPPIUS_PROFILE", "test")
        .env("HIPPIUS_PROJECT", "project")
        .env("GM_HIPPIUS_TESTNET_IMAGE", IMAGE)
        .current_dir(dir);
    command
}

#[path = "hippius/cleanup.rs"]
mod cleanup;

#[test]
fn canary_candidate_requires_a_verified_link_and_separate_destination() {
    let temp = canary_fixture();
    let dir = temp.path();
    let file = dir.join("candidate.json");
    let candidate = file.to_str().expect("path");
    let args = ["--canary-candidate", candidate];
    let before = config(dir);
    output(
        &resume_canary(
            dir,
            &[
                "--canary-candidate",
                candidate,
                "--gateway-fixture",
                candidate,
            ],
        ),
        false,
    );
    fs::write(dir.join("badvm"), "").expect("conflicting VM");
    output(&resume_canary(dir, &args), false);
    assert!(!file.exists());
    unchanged(dir, &before);
    fs::remove_file(dir.join("badvm")).expect("reset VM");
    output(&resume_canary(dir, &args), true);
    let saved = config(dir);
    let worker = &saved["networks"]["testnet"]["hippius_workers"][0];
    let data: Value = serde_json::from_slice(&fs::read(&file).expect("candidate")).expect("JSON");
    assert_eq!(
        data,
        json!({
            "version": "hippius-canary-input-v1",
            "app_name": "hip",
            "vm_id": "vm-1",
            "region": "NL",
            "image": IMAGE,
            "owner_public_hex": worker["owner_public_hex"],
            "compose_sha256": worker["compose_sha256"],
        })
    );
    assert_eq!(
        file.metadata().expect("metadata").permissions().mode() & 0o077,
        0
    );
    output(
        &resume_canary(dir, &["--gateway-fixture", candidate]),
        false,
    );
    assert!(!dir.join("unexpected").exists());
    unchanged(dir, &saved);
}

#[test]
fn placed_region_alone_confirms_each_source_and_rejects_later_moves() {
    for source in ["placedapp", "placedvm", "placedlist"] {
        let temp = canary_fixture();
        let dir = temp.path();
        fs::write(dir.join(source), "").expect("select source");
        output(&resume_canary(dir, &[]), true);
        let saved = config(dir);
        fs::write(dir.join("moved"), "").expect("change VM placement");
        let export = dir.join("fixture.json");
        let result = resume_canary(dir, &["--gateway-fixture", export.to_str().expect("path")]);
        assert!(output(&result, false).contains("region"));
        assert!(!export.exists() && !dir.join("unexpected").exists());
        unchanged(dir, &saved);
    }
}

#[test]
fn canary_reconciles_one_link_after_a_lost_reply_without_creating_or_sending_secrets() {
    let temp = canary_fixture();
    let dir = temp.path();
    let before = config(dir);
    let resume = |extra: &[&str]| resume_canary(dir, extra);
    for flag in [
        "ambiguous",
        "mismatch",
        "badlist",
        "badvm",
        "badapp",
        "moved",
        "region",
        "size",
        "wrongvm",
        "missing",
        "missingregion",
    ] {
        fs::write(dir.join(flag), "").expect("setup");
        output(&resume(&[]), false);
        unchanged(dir, &before);
        fs::remove_file(dir.join(flag)).expect("clear");
    }
    let export = dir.join("fixture.json");
    let text = output(
        &resume(&["--gateway-fixture", export.to_str().expect("path")]),
        true,
    );
    assert!(text.contains("vm-1") && text.contains("no secrets sent") && export.is_file());
    assert!(text.contains("gmcli --network testnet worker resume hip --provision-canary"));
    let saved = config(dir);
    assert_eq!(
        saved["networks"]["testnet"]["hippius_workers"][0]["pending"]["vm_id"],
        "vm-1"
    );
    fs::write(dir.join("listed"), "").expect("region only in app listing");
    output(&resume(&[]), true);
    output(&resume(&["--vm-id", "vm-2"]), false);
    output(&resume(&["--provision-canary"]), false);
    output(&run(dir, &["worker", "remove", "hip", "--keep-cvm"]), false);
    unchanged(dir, &saved);
    assert!(!dir.join("unexpected").exists());
}

#[test]
fn canary_refuses_production_rosters_even_under_testnet() {
    let temp = fixture();
    let dir = temp.path();
    let mut before = config(dir);
    for (saved, effective) in [
        ("https://registry.saygm.com", "https://registry.saygm.com"),
        (
            "https://test-registry.saygm.com",
            "https://registry.saygm.com",
        ),
        (
            "https://registry.saygm.com",
            "https://test-registry.saygm.com",
        ),
        (
            "http://127.0.0.1:8000@registry.saygm.com",
            "http://127.0.0.1:8000@registry.saygm.com",
        ),
    ] {
        before["networks"]["testnet"]["api_url"] = json!(saved);
        write_config(dir, &before);
        let out = run(
            dir,
            &[
                "--network",
                "testnet",
                "--api-url",
                effective,
                "worker",
                "add",
                "--cloud",
                "hippius",
                "--app-name",
                "hip",
                "--launch-canary",
                "project",
                "--image-ref",
                IMAGE,
                "--yes",
            ],
        );
        let message = output(&out, false);
        assert!(
            message.contains("requires the testnet registry"),
            "{message}"
        );
        unchanged(dir, &before);
    }
}

#[test]
fn launch_needs_testnet_approval_and_never_switches_cloud() {
    let dir = fixture();
    let before = config(dir.path());
    for cloud in ["phala", "hippius"] {
        for yes in [false, true] {
            let mut args = vec![
                "worker",
                "add",
                "--cloud",
                cloud,
                "--app-name",
                "canary",
                "--launch-canary",
                "project",
                "--image-ref",
                IMAGE,
            ];
            if yes {
                args.push("--yes");
            }
            output(&run(dir.path(), &args), false);
        }
    }
    unchanged(dir.path(), &before);
}
