//! Exercise the shipped payout-address commands against the registry wire contract.
#![expect(clippy::expect_used, clippy::unwrap_used, reason = "test assertions")]

use gm_miner_cli::{
    config::{Config, HotkeyRecord, NetworkEntry, ProviderKeys, TokenEntry, WorkerRecord},
    network::Network,
};
use serde_json::{json, Value};
use wiremock::{
    matchers::{body_json, method, path},
    Mock, MockServer, ResponseTemplate,
};

const INPUT_ADDRESS: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NORMALIZED_ADDRESS: &str = "0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa";
const COLDKEY: &str = "5ColdkeyExample";
const HOTKEY: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
const SIGNATURE: &str = "0x0123456789abcdef";

fn config(api_url: &str, wallet_name: Option<&str>) -> Config {
    let mut cfg = Config::default();
    cfg.set_network(Network::Testnet);
    cfg.networks.insert(
        "testnet".to_owned(),
        NetworkEntry {
            api_url: Some(api_url.to_owned()),
            tokens: Some(TokenEntry {
                access_token: Some("test-jwt".to_owned()),
                ..Default::default()
            }),
            registered_hotkey: Some(HotkeyRecord {
                ss58: HOTKEY.to_owned(),
                name: Some("miner".to_owned()),
                wallet_name: wallet_name.map(str::to_owned),
                verified: true,
            }),
            ..Default::default()
        },
    );
    cfg
}

fn onboarded_config(api_url: &str) -> Config {
    let mut cfg = config(api_url, None);
    cfg.provider_keys = Some(ProviderKeys {
        anthropic: Some("sk-ant-test".to_owned()),
        ..Default::default()
    });
    cfg.networks
        .get_mut("testnet")
        .unwrap()
        .workers
        .push(WorkerRecord {
            worker_id: "01JTESTWORKER".to_owned(),
            ..Default::default()
        });
    cfg
}

fn write_config(dir: &tempfile::TempDir, cfg: &Config) {
    std::fs::write(
        dir.path().join("config.json"),
        serde_json::to_vec(cfg).unwrap(),
    )
    .unwrap();
}

async fn run_gmcli(dir: &tempfile::TempDir, args: &[&str]) -> std::process::Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_gmcli"))
        .args(args)
        .env("GMCLI_CONFIG_DIR", dir.path())
        .output()
        .await
        .unwrap()
}

fn install_fake_phala(dir: &tempfile::TempDir) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let phala = bin.join("phala");
    std::fs::write(&phala, "#!/bin/sh\nprintf '1.2.1\\n'\n").unwrap();
    let mut permissions = std::fs::metadata(&phala).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&phala, permissions).unwrap();
    bin
}

fn assert_table_section(
    output: &str,
    heading: &str,
    next_heading: Option<&str>,
    headers: &[&str],
    rows: &[Vec<String>],
) {
    let marker = format!("{heading}:\n");
    let after_heading = output
        .split_once(&marker)
        .expect("section heading is present in output")
        .1;
    let section = if let Some(next_heading) = next_heading {
        let next = format!("\n{next_heading}:");
        after_heading
            .split_once(&next)
            .expect("next section heading is present in output")
            .0
    } else {
        after_heading
    };
    let mut expected = String::new();
    for line in gm_miner_cli::table::render(headers, rows) {
        expected.push_str("  ");
        expected.push_str(&line);
        expected.push('\n');
    }
    assert_eq!(section, expected, "wrong {heading} table rows or widths");
    let widths = section.lines().map(str::len).collect::<Vec<_>>();
    assert!(
        widths.iter().all(|width| *width == widths[0]),
        "{heading} table is ragged: {section:?}"
    );
}

async fn mount_capability(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/capabilities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "capabilities": ["payout-address"]
        })))
        .mount(server)
        .await;
}

fn challenge_response() -> Value {
    json!({
        "message": "gm-payout-address/v1|network=testnet|netuid=482|hotkey=5Hotkey|coldkey=5ColdkeyExample|chain=base|asset=usdc|address=0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa|nonce=01JGF0|expires=2026-12-01T10:30:00Z",
        "coldkey": COLDKEY,
        "address": NORMALIZED_ADDRESS,
        "expires_at": "2026-12-01T10:30:00Z"
    })
}

fn address_status(current: Option<Value>, pending: Option<Value>, history: Vec<Value>) -> Value {
    let current = current.unwrap_or(Value::Null);
    let pending = pending.unwrap_or(Value::Null);
    let history = Value::Array(history);
    json!({
        "current": current,
        "pending": pending,
        "history": history
    })
}

fn entry(address: &str, set_at: &str) -> Value {
    json!({
        "chain": "base",
        "asset": "usdc",
        "address": address,
        "coldkey": COLDKEY,
        "set_at": set_at
    })
}

fn miner_status() -> Value {
    json!({
        "hotkey": HOTKEY,
        "status": "registered",
        "last_attestation_at": null,
        "image_compose_hash": null,
        "products": []
    })
}

#[tokio::test]
async fn non_tty_set_prints_normalised_address_coldkey_command_and_confirm_instruction() {
    let server = MockServer::start().await;
    mount_capability(&server).await;
    Mock::given(method("POST"))
        .and(path("/miners/me/payout-address/challenge"))
        .and(body_json(
            json!({"chain": "base", "address": INPUT_ADDRESS}),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(challenge_response()))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    write_config(&dir, &config(&server.uri(), Some("coldkey-prod")));

    // Captured stdin/stdout are pipes, so this is the non-TTY path.
    let output = run_gmcli(&dir, &["payout-address", "set", INPUT_ADDRESS]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains(&format!("Address : {NORMALIZED_ADDRESS}")),
        "{stdout}"
    );
    assert!(stdout.contains(&format!("Coldkey : {COLDKEY}")), "{stdout}");
    assert!(
        stdout.contains(&format!(
            "btcli wallet sign --wallet-name coldkey-prod --no-use-hotkey --message '{}'",
            challenge_response()["message"].as_str().unwrap()
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("Next: gmcli payout-address confirm <signature>"),
        "{stdout}"
    );
}

#[tokio::test]
async fn set_uses_the_coldkey_wallet_placeholder_when_no_wallet_name_is_configured() {
    let server = MockServer::start().await;
    mount_capability(&server).await;
    Mock::given(method("POST"))
        .and(path("/miners/me/payout-address/challenge"))
        .and(body_json(
            json!({"chain": "base", "address": INPUT_ADDRESS}),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(challenge_response()))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    write_config(&dir, &config(&server.uri(), None));

    let output = run_gmcli(&dir, &["payout-address", "set", INPUT_ADDRESS]).await;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains(&format!(
            "btcli wallet sign --wallet-name '<coldkey-wallet>' --no-use-hotkey --message '{}'",
            challenge_response()["message"].as_str().unwrap()
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "Replace `<coldkey-wallet>` with your coldkey wallet name before running the command."
        ),
        "{stdout}"
    );
}

#[tokio::test]
async fn malformed_address_is_rejected_before_any_registry_request() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    write_config(&dir, &config(&server.uri(), None));

    let output = run_gmcli(&dir, &["payout-address", "set", "not-an-address"]).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("exactly 40 hexadecimal characters"));
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn unsupported_registry_explains_the_payout_address_capability_gap() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/capabilities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"capabilities": []})))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    write_config(&dir, &config(&server.uri(), None));

    let output = run_gmcli(&dir, &["payout-address", "show"]).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("this registry does not support payout addresses yet"));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/capabilities");
}

#[tokio::test]
async fn status_keeps_miner_output_when_payout_capability_or_endpoint_is_unavailable() {
    for (capabilities, payout_status, expected_line) in [
        (
            json!([]),
            None,
            "Payout address: unsupported by this registry",
        ),
        (
            json!(["payout-address"]),
            Some(503),
            "Payout address: status unavailable",
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(miner_status()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "capabilities": capabilities
            })))
            .expect(1)
            .mount(&server)
            .await;
        if let Some(status) = payout_status {
            Mock::given(method("GET"))
                .and(path("/miners/me/payout-address"))
                .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                    "detail": {"code": "chain_owner_unavailable"}
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        let dir = tempfile::tempdir().unwrap();
        write_config(&dir, &config(&server.uri(), None));

        let output = run_gmcli(&dir, &["status"]).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("Miner status (testnet)"), "{stdout}");
        assert!(stdout.contains(HOTKEY), "{stdout}");
        assert!(stdout.contains(expected_line), "{stdout}");
    }
}

#[tokio::test]
async fn init_degrades_gracefully_on_older_or_unavailable_payout_endpoints() {
    for (capability_status, capabilities, payout_status, expected) in [
        (
            200,
            json!([]),
            None,
            "This registry does not support payout addresses yet",
        ),
        (
            404,
            json!([]),
            None,
            "This registry does not support payout addresses yet",
        ),
        (
            200,
            json!(["payout-address"]),
            Some(503),
            "Payout-address status is unavailable",
        ),
        (503, json!([]), None, "Payout-address status is unavailable"),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/capabilities"))
            .respond_with(
                ResponseTemplate::new(capability_status).set_body_json(json!({
                    "capabilities": capabilities
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        if let Some(status) = payout_status {
            Mock::given(method("GET"))
                .and(path("/miners/me/payout-address"))
                .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                    "detail": {"code": "chain_owner_unavailable"}
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        let dir = tempfile::tempdir().unwrap();
        write_config(&dir, &onboarded_config(&server.uri()));

        let output = run_gmcli(&dir, &["init", "--yes"]).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains(expected), "{stdout}");
        assert!(stdout.contains("Not finished —"), "{stdout}");
        assert!(
            stdout.contains("gmcli payout-address set <0x…>"),
            "{stdout}"
        );
    }
}

#[tokio::test]
async fn init_treats_an_existing_payout_address_as_a_completed_step() {
    let server = MockServer::start().await;
    mount_capability(&server).await;
    Mock::given(method("GET"))
        .and(path("/miners/me/payout-address"))
        .respond_with(ResponseTemplate::new(200).set_body_json(address_status(
            Some(entry(NORMALIZED_ADDRESS, "2026-12-01T10:00:00Z")),
            None,
            vec![entry(NORMALIZED_ADDRESS, "2026-12-01T10:00:00Z")],
        )))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    write_config(&dir, &onboarded_config(&server.uri()));

    let output = run_gmcli(&dir, &["init", "--yes"]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("a payout address is already configured"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("  $ gmcli payout-address set <0x…>"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Not finished — 1 step(s) still to do"),
        "{stdout}"
    );
}

#[tokio::test]
async fn confirm_submits_signature_and_prints_the_confirmed_address() {
    let server = MockServer::start().await;
    mount_capability(&server).await;
    Mock::given(method("PUT"))
        .and(path("/miners/me/payout-address"))
        .and(body_json(json!({"signature": SIGNATURE})))
        .respond_with(ResponseTemplate::new(200).set_body_json(address_status(
            Some(entry(NORMALIZED_ADDRESS, "2026-12-01T10:00:00Z")),
            None,
            vec![entry(NORMALIZED_ADDRESS, "2026-12-01T10:00:00Z")],
        )))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    write_config(&dir, &config(&server.uri(), None));

    let output = run_gmcli(&dir, &["payout-address", "confirm", SIGNATURE]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains(&format!(
            "Payout address set to {NORMALIZED_ADDRESS} (Base USDC)"
        )),
        "{stdout}"
    );
    assert!(stdout.contains(COLDKEY), "{stdout}");
}

#[tokio::test]
async fn each_confirm_registry_code_has_actionable_guidance() {
    let cases = [
        ("bad_checksum", 422, "valid EIP-55 address"),
        ("invalid_address", 422, "0x-prefixed 40-hex-digit address"),
        ("bad_signature", 400, "current coldkey"),
        (
            "chain_owner_unavailable",
            503,
            "could not read the chain owner; retry shortly",
        ),
        ("challenge_expired", 409, "challenge expired"),
        ("coldkey_changed", 409, "challenge was consumed"),
        (
            "hotkey_not_on_chain",
            409,
            "hotkey has no owner on this network",
        ),
        ("no_pending_challenge", 409, "Request a fresh challenge"),
    ];
    for (code, status, guidance) in cases {
        let server = MockServer::start().await;
        mount_capability(&server).await;
        Mock::given(method("PUT"))
            .and(path("/miners/me/payout-address"))
            .and(body_json(json!({"signature": SIGNATURE})))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                "detail": {"code": code}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        write_config(&dir, &config(&server.uri(), None));

        let output = run_gmcli(&dir, &["payout-address", "confirm", SIGNATURE]).await;
        assert!(!output.status.success(), "{code} unexpectedly succeeded");
        let stderr = String::from_utf8(output.stderr).unwrap();
        for expected in [code, guidance] {
            assert!(
                stderr.contains(expected),
                "{code}: missing {expected:?}: {stderr}"
            );
        }
    }
}

#[tokio::test]
async fn show_renders_current_pending_history_and_the_empty_case() {
    let server = MockServer::start().await;
    mount_capability(&server).await;
    let current_set_at = "2026-12-01T10:00:00Z";
    let pending_address = "0x2222222222222222222222222222222222222222";
    let pending_expires = "2026-12-01T11:00:00Z";
    let historical_address = "0x3333333333333333333333333333333333333333";
    let historical_set_at = "2026-11-30T10:00:00Z";
    Mock::given(method("GET"))
        .and(path("/miners/me/payout-address"))
        .respond_with(ResponseTemplate::new(200).set_body_json(address_status(
            Some(entry(NORMALIZED_ADDRESS, current_set_at)),
            Some(json!({
                "address": pending_address,
                "expires_at": pending_expires
            })),
            vec![
                entry(NORMALIZED_ADDRESS, current_set_at),
                entry(historical_address, historical_set_at),
            ],
        )))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    write_config(&dir, &config(&server.uri(), None));

    let output = run_gmcli(&dir, &["payout-address", "show"]).await;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let headers = ["CHAIN", "ASSET", "ADDRESS", "COLDKEY", "SET AT"];
    assert_table_section(
        &stdout,
        "Current",
        Some("Pending"),
        &headers,
        &[vec![
            "base".to_owned(),
            "usdc".to_owned(),
            NORMALIZED_ADDRESS.to_owned(),
            COLDKEY.to_owned(),
            current_set_at.to_owned(),
        ]],
    );
    assert_table_section(
        &stdout,
        "Pending",
        Some("History"),
        &["ADDRESS", "EXPIRES"],
        &[vec![pending_address.to_owned(), pending_expires.to_owned()]],
    );
    assert_table_section(
        &stdout,
        "History",
        None,
        &headers,
        &[
            vec![
                "base".to_owned(),
                "usdc".to_owned(),
                NORMALIZED_ADDRESS.to_owned(),
                COLDKEY.to_owned(),
                current_set_at.to_owned(),
            ],
            vec![
                "base".to_owned(),
                "usdc".to_owned(),
                historical_address.to_owned(),
                COLDKEY.to_owned(),
                historical_set_at.to_owned(),
            ],
        ],
    );

    let empty_server = MockServer::start().await;
    mount_capability(&empty_server).await;
    Mock::given(method("GET"))
        .and(path("/miners/me/payout-address"))
        .respond_with(ResponseTemplate::new(200).set_body_json(address_status(
            None,
            None,
            Vec::new(),
        )))
        .mount(&empty_server)
        .await;
    let empty_dir = tempfile::tempdir().unwrap();
    write_config(&empty_dir, &config(&empty_server.uri(), None));
    let output = run_gmcli(&empty_dir, &["payout-address", "show"]).await;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    for expected in ["Current:\n  none", "Pending:\n  none", "History:\n  none"] {
        assert!(stdout.contains(expected), "missing {expected:?}: {stdout}");
    }
}

#[tokio::test]
async fn status_and_doctor_show_set_and_unset_payout_address_lines() {
    for (current, expected_status, expected_doctor) in [
        (
            None,
            "Payout address: not set — gmcli payout-address set <0x…>",
            "[warn] Payout address (Base USDC)",
        ),
        (
            Some(entry(NORMALIZED_ADDRESS, "2026-12-01T10:00:00Z")),
            "Payout address:",
            "[ok] Payout address (Base USDC)",
        ),
    ] {
        let server = MockServer::start().await;
        mount_capability(&server).await;
        Mock::given(method("GET"))
            .and(path("/miners/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(miner_status()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/miners/me/payout-address"))
            .respond_with(ResponseTemplate::new(200).set_body_json(address_status(
                current.clone(),
                None,
                current.clone().into_iter().collect(),
            )))
            .expect(2)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        write_config(&dir, &onboarded_config(&server.uri()));

        let status = run_gmcli(&dir, &["status"]).await;
        assert!(
            status.status.success(),
            "{}",
            String::from_utf8_lossy(&status.stderr)
        );
        let status_text = String::from_utf8(status.stdout).unwrap();
        assert!(status_text.contains(expected_status), "{status_text}");
        if current.is_some() {
            assert!(status_text.contains(NORMALIZED_ADDRESS), "{status_text}");
        }

        let fake_bin = install_fake_phala(&dir);
        let doctor = tokio::process::Command::new(env!("CARGO_BIN_EXE_gmcli"))
            .args(["doctor"])
            .env("GMCLI_CONFIG_DIR", dir.path())
            .env("PHALA_API_KEY", "test-phala-key")
            .env("PATH", fake_bin)
            .output()
            .await
            .unwrap();
        assert!(
            doctor.status.success(),
            "{}",
            String::from_utf8_lossy(&doctor.stderr)
        );
        let doctor_text = String::from_utf8(doctor.stdout).unwrap();
        assert!(doctor_text.contains(expected_doctor), "{doctor_text}");
        if current.is_some() {
            assert!(doctor_text.contains(NORMALIZED_ADDRESS), "{doctor_text}");
        } else {
            assert!(
                doctor_text.contains("gmcli payout-address set"),
                "{doctor_text}"
            );
        }
    }
}

#[tokio::test]
async fn init_leaves_skipped_payout_address_outstanding_and_omits_success_banner() {
    let dir = tempfile::tempdir().unwrap();
    let output = run_gmcli(&dir, &["init", "--yes"]).await;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("gmcli payout-address set <0x…>"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Not finished — 6 step(s) still to do"),
        "{stdout}"
    );
    assert!(!stdout.contains("All set."), "{stdout}");
}

#[cfg(unix)]
#[tokio::test]
async fn init_with_terminal_stdin_and_redirected_stdout_does_not_read_a_signature() {
    use std::{
        fs::File,
        io::Write as _,
        process::{Command, Stdio},
    };

    let server = MockServer::start().await;
    mount_capability(&server).await;
    Mock::given(method("GET"))
        .and(path("/miners/me/payout-address"))
        .respond_with(ResponseTemplate::new(200).set_body_json(address_status(
            None,
            None,
            Vec::new(),
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/miners/me/payout-address/challenge"))
        .and(body_json(
            json!({"chain": "base", "address": INPUT_ADDRESS}),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(challenge_response()))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    write_config(&dir, &onboarded_config(&server.uri()));
    let pty = nix::pty::openpty(None, None).unwrap();
    let mut terminal_input = File::from(pty.master);
    let child = Command::new(env!("CARGO_BIN_EXE_gmcli"))
        .arg("init")
        .env("GMCLI_CONFIG_DIR", dir.path())
        .stdin(Stdio::from(pty.slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // The first blank leaves the discount outstanding; the second runs the
    // payout step; then the address creates its challenge. Ctrl-D gives a
    // mistaken signature prompt EOF instead of letting the regression hang.
    terminal_input
        .write_all(format!("\n\n{INPUT_ADDRESS}\n\x04").as_bytes())
        .unwrap();
    drop(terminal_input);

    let output = child
        .wait_with_output()
        .expect("gmcli init exits after the address challenge");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}\n{stdout}");
    assert!(
        stdout.contains("gmcli payout-address confirm <signature>"),
        "{stdout}"
    );
    assert!(!stdout.contains("Coldkey signature:"), "{stdout}");
}

#[cfg(unix)]
#[tokio::test]
async fn init_displays_bad_signature_details_and_the_confirmation_retry() {
    use std::{
        fs::File,
        io::{Read as _, Write as _},
        process::{Command, Stdio},
        thread,
    };

    let server = MockServer::start().await;
    mount_capability(&server).await;
    Mock::given(method("GET"))
        .and(path("/miners/me/payout-address"))
        .respond_with(ResponseTemplate::new(200).set_body_json(address_status(
            None,
            None,
            Vec::new(),
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/miners/me/payout-address/challenge"))
        .respond_with(ResponseTemplate::new(201).set_body_json(challenge_response()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/miners/me/payout-address"))
        .and(body_json(json!({"signature": SIGNATURE})))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "detail": {"code": "bad_signature"}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    write_config(&dir, &onboarded_config(&server.uri()));
    let pty = nix::pty::openpty(None, None).unwrap();
    let mut terminal_input = File::from(pty.master);
    let mut terminal_reader = terminal_input.try_clone().unwrap();
    let output_reader = thread::spawn(move || {
        let mut output = Vec::new();
        let _ = terminal_reader.read_to_end(&mut output);
        output
    });
    let terminal_output = File::from(pty.slave);
    let mut child = Command::new(env!("CARGO_BIN_EXE_gmcli"))
        .arg("init")
        .env("GMCLI_CONFIG_DIR", dir.path())
        .stdin(Stdio::from(terminal_output.try_clone().unwrap()))
        .stdout(Stdio::from(terminal_output))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    terminal_input
        .write_all(format!("\n\n{INPUT_ADDRESS}\n{SIGNATURE}\n").as_bytes())
        .unwrap();
    drop(terminal_input);
    let status = child.wait().unwrap();
    let stdout = String::from_utf8_lossy(&output_reader.join().unwrap()).into_owned();

    assert!(status.success(), "{stdout}");
    assert!(stdout.contains("error=bad_signature"), "{stdout}");
    assert!(
        stdout.contains(concat!(
            "The challenge remains usable; retry with ",
            "`gmcli payout-address confirm <signature>` before it expires."
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("gmcli payout-address confirm <signature>"),
        "{stdout}"
    );
    assert!(stdout.contains("Not finished —"), "{stdout}");
}
