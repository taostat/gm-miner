use super::{
    config, fixture, fs, hipc, json, output, prepare, run, unchanged, write_config, Path, TempDir,
    Value,
};
use chrono::Utc;
use std::os::unix::fs::PermissionsExt as _;

const JOURNAL: &str = "rehearsal-testnet-hip.json";

fn command(dir: &Path, args: &[&str], success: bool) -> String {
    let mut command = vec![
        "worker",
        "rehearse",
        "hip",
        "--account",
        "lab",
        "--project",
        "pilot",
    ];
    command.extend(args);
    let text = output(&run(dir, &command), success);
    assert!(!dir.join("hipc-called").exists());
    text
}

fn start() -> TempDir {
    let dir = fixture();
    hipc(dir.path(), ": >hipc-called; exit 99");
    output(&prepare(dir.path(), "hip"), true);
    let before = config(dir.path());
    assert!(command(dir.path(), &[], true).contains("Response lost"));
    unchanged(dir.path(), &before);
    dir
}

fn checkpoint(dir: &Path) -> Value {
    serde_json::from_slice(&fs::read(dir.join(JOURNAL)).expect("journal")).expect("journal JSON")
}

fn snapshot(dir: &Path, id: &str) -> Value {
    let journal = checkpoint(dir);
    let mut app = journal["intent"].clone();
    app.as_object_mut().expect("intent").remove("network");
    app["vm_id"] = json!(id);
    json!({
        "account":"lab", "project":"pilot", "complete":true,
        "challenge":journal["challenge"], "observed_at":Utc::now().timestamp(),
        "apps":[app],
        "detail":{"app":app, "compose":fs::read_to_string(dir.join("hip/hippius-compose.yaml")).expect("compose")}
    })
}

fn observe(dir: &Path, sample: &Value, cleanup: Option<&str>, success: bool) -> String {
    let mut args = vec!["--snapshot", "response.json"];
    if let Some(vm) = cleanup {
        args.extend(["--check-cleanup", vm]);
    }
    fs::write(dir.join("response.json"), sample.to_string()).expect("write fixture");
    command(dir, &args, success)
}

#[test]
fn explicit_rehearsal_network_never_changes_the_saved_selection() {
    let dir = start();
    let dir = dir.path();
    let mut before = config(dir);
    before["active_network"] = json!("mainnet");
    write_config(dir, &before);
    let args = [
        "worker",
        "rehearse",
        "hip",
        "--account",
        "lab",
        "--project",
        "pilot",
    ];
    for (flag, success) in [
        (&["--testnet"][..], true),
        (&["--network", "testnet"][..], false),
    ] {
        let mut command = [flag, &args].concat();
        if !success {
            command.extend(["--snapshot", "missing.json"]);
        }
        output(&run(dir, &command), success);
        unchanged(dir, &before);
    }
}

#[test]
fn restart_never_reissues_create_or_promotes_simulated_identity() {
    let dir = start();
    let dir = dir.path();
    let before = config(dir);
    let state = checkpoint(dir);
    assert_eq!(state["state"]["phase"], "create_uncertain");
    let path = dir.join(JOURNAL);
    assert_eq!(
        path.metadata().expect("journal").permissions().mode() & 0o777,
        0o600
    );
    for field in ["owner_pem", "node_secret"] {
        let secret = before["networks"]["testnet"]["hippius_workers"][0][field].to_string();
        assert!(!state.to_string().contains(&secret));
    }
    assert!(command(dir, &[], true).contains("Do not retry creation"));
    fs::write(dir.join("response.json"), "{untrusted-text").expect("broken reply");
    command(dir, &["--snapshot", "response.json"], false);
    let first = snapshot(dir, "vm-1");
    observe(dir, &first, Some("vm-1"), false);
    assert_eq!(state, checkpoint(dir));
    assert!(observe(dir, &first, None, true).contains("Recovered simulated VM"));
    let recovered = checkpoint(dir);
    assert_eq!(recovered["state"]["vm_id"], "vm-1");
    assert_ne!(state["challenge"], recovered["challenge"]);
    assert!(command(dir, &[], true).contains("Previously recovered"));
    assert!(observe(dir, &first, Some("vm-1"), false).contains("Stale"));
    let fresh = snapshot(dir, "vm-1");
    observe(dir, &fresh, Some("vm-2"), false);
    for cleanup in [None, Some("vm-1")] {
        assert!(
            observe(dir, &snapshot(dir, "vm-2"), cleanup, false).contains("Refusing to replace")
        );
    }
    assert_eq!(recovered, checkpoint(dir));
    assert!(observe(dir, &fresh, Some("vm-1"), true).contains("No deletion authorized"));
    observe(dir, &fresh, Some("vm-1"), false);
    assert!(output(&run(dir, &["worker", "resume", "hip"]), true).contains("No VM linked"));
    assert!(!dir.join("hipc-called").exists());
    unchanged(dir, &before);
    fs::write(&path, "untrusted-text").expect("corrupt journal");
    command(dir, &[], false);
    assert_eq!(
        fs::read_to_string(path).expect("corruption preserved"),
        "untrusted-text"
    );
}

#[test]
fn concurrent_resumes_consume_the_same_observation_only_once() {
    let dir = start();
    let dir = dir.path();
    let sample = snapshot(dir, "vm-1");
    fs::write(dir.join("response.json"), sample.to_string()).expect("write fixture");
    let resume = || {
        run(
            dir,
            &[
                "worker",
                "rehearse",
                "hip",
                "--account",
                "lab",
                "--project",
                "pilot",
                "--snapshot",
                "response.json",
            ],
        )
    };
    let mut results = std::thread::scope(|scope| {
        let other = scope.spawn(resume);
        [resume(), other.join().expect("concurrent command")]
    });
    results.sort_by_key(|r| r.status.success());
    assert!(output(&results[0], false).contains("Stale"));
    assert!(output(&results[1], true).contains("Recovered simulated VM"));
    assert_eq!(checkpoint(dir)["state"]["vm_id"], "vm-1");
}

#[test]
fn recovery_and_cleanup_require_unique_fresh_owner_and_exact_compose() {
    let dir = start();
    let dir = dir.path();
    let before = config(dir);
    for cleanup in [None, Some("vm-1")] {
        // The stale response postdates the challenge. Only the age limit can reject it.
        let mut state = checkpoint(dir);
        state["issued_at"] = json!(Utc::now().timestamp() - 180);
        fs::write(dir.join(JOURNAL), state.to_string()).expect("older checkpoint");
        let sample = snapshot(dir, "vm-1");
        let mut bad = Vec::new();
        for (pointer, replacement) in [
            ("/apps", json!([])),
            ("/complete", json!(false)),
            ("/detail", Value::Null),
            ("/observed_at", json!(Utc::now().timestamp() - 120)),
            ("/observed_at", json!(Utc::now().timestamp() + 120)),
            ("/account", json!("different")),
            ("/project", json!("different")),
            ("/detail/app/vm_id", json!("vm-2")),
            ("/detail/compose", json!("untrusted-text")),
        ] {
            let mut item = sample.clone();
            *item.pointer_mut(pointer).expect("fixture field") = replacement;
            bad.push(item);
        }
        for field in [
            "name",
            "account",
            "project",
            "region",
            "owner_public_hex",
            "compose_sha256",
        ] {
            let mut item = sample.clone();
            item["apps"][0][field] = json!("different");
            item["detail"]["app"][field] = json!("different");
            bad.push(item);
        }
        for field in ["name", "vm_id", "owner_public_hex", "compose_sha256"] {
            let mut item = sample.clone();
            let mut ambiguous = json!({
                "account":"lab", "project":"pilot", "region":"FR", "name":"other",
                "vm_id":"vm-2", "owner_public_hex":"other", "compose_sha256":"other"
            });
            ambiguous[field] = sample["apps"][0][field].clone();
            item["apps"].as_array_mut().expect("apps").push(ambiguous);
            bad.push(item);
        }
        for invalid in bad {
            observe(dir, &invalid, cleanup, false);
            assert_eq!(state, checkpoint(dir));
        }
        observe(dir, &sample, cleanup, true);
    }
    unchanged(dir, &before);
}

#[test]
fn replay_rejects_foreign_scope_existing_handles_and_real_links() {
    let dir = start();
    let dir = dir.path();
    let before = config(dir);
    let original = checkpoint(dir);
    for (account, project) in [("other", "pilot"), ("lab", "other")] {
        let result = run(
            dir,
            &[
                "worker",
                "rehearse",
                "hip",
                "--account",
                account,
                "--project",
                project,
            ],
        );
        assert!(output(&result, false).contains("scope or plan changed"));
    }
    for id in ["legacy", "phala-worker", "cvm-1", "--yes", "not/valid"] {
        observe(dir, &snapshot(dir, id), None, false);
    }
    unchanged(dir, &before);
    let foreign = snapshot(dir, "vm-1");
    let mut cfg = before.clone();
    cfg["active_network"] = json!("mainnet");
    write_config(dir, &cfg);
    fs::rename(dir.join("hip"), dir.join("testnet-hip")).expect("save testnet export");
    output(&prepare(dir, "hip"), true);
    command(dir, &[], true);
    assert!(observe(dir, &foreign, None, false).contains("Stale"));
    assert!(dir.join("rehearsal-mainnet-hip.json").exists());
    let mut cfg = before;
    cfg["networks"]["testnet"]["hippius_workers"][0]["pending"] =
        json!({"operation":"verify_guest","vm_id":"vm-live"});
    write_config(dir, &cfg);
    assert!(command(dir, &[], false).contains("unlinked"));
    assert_eq!(original, checkpoint(dir));
    unchanged(dir, &cfg);
}

fn sample(dir: &Path, event: Value) -> Value {
    let mut sample = snapshot(dir, "vm-1");
    if matches!(event["kind"].as_str(), Some("vm_status" | "release")) {
        sample["apps"] = json!([]);
        sample["detail"] = Value::Null;
    }
    if matches!(
        event["kind"].as_str(),
        Some("runtime" | "provision" | "stream")
    ) {
        sample["allocation"] = json!({
            "vm":{"vm_id":"vm-1", "status":"running", "public_ip":"1.1.1.1"},
            "ip":{"public_ip":{"address":"1.1.1.1","state":"applied","applied_at":"2026-01-01T10:00:00Z",
                 "network_ready":false,"guest_inbound":{"state":"pending"}}}
        });
    }
    sample["event"] = event;
    sample
}

fn step(dir: &Path, event: &Value, expected: &str) {
    let reply = sample(dir, event.clone());
    observe(dir, &reply, None, true);
    let after = checkpoint(dir);
    assert_eq!(after["state"]["stage"]["step"], expected);
    command(dir, &[], true);
    assert!(observe(dir, &reply, None, false).contains("Stale"));
    assert_eq!(after, checkpoint(dir));
}

fn reject(dir: &Path, event: &Value, mutations: &[(&str, Value)]) {
    let state = checkpoint(dir);
    for (field, invalid) in mutations {
        let mut bad = event.clone();
        *bad.pointer_mut(field).expect("fixture field") = invalid.clone();
        observe(dir, &sample(dir, bad), None, false);
        assert_eq!(state, checkpoint(dir));
    }
}

fn guest_events(dir: &Path, key: &str, previous: Option<&Value>, local_h2: bool) -> Value {
    let journal = checkpoint(dir);
    let token_id = journal["challenge"].clone();
    let mut verdict = json!({
        "vm_id":"vm-1", "compose_sha256":journal["intent"]["compose_sha256"],
        "manifest_sha256":"a".repeat(64), "manifest_trust":"index",
        "spki_sha256":key, "spki_source":"handshake", "nonce_source":"fresh",
        "nonce_hex":token_id, "spki_bound":true, "channel_bound":true,
        "state":"awaiting-secrets", "foreign":0
    });
    let mut provision = json!({"kind":"provision", "verdict":verdict, "push":{
        "vm_id":"vm-1", "compose_sha256":verdict["compose_sha256"], "spki_sha256":key,
        "secrets_pushed":2, "status":"running", "token_id":token_id
    }});
    if local_h2 || previous.is_some() {
        provision["push"]["local_h2"] = json!(local_h2);
    }
    reject(
        dir,
        &provision,
        &[
            ("/verdict/vm_id", json!("vm-2")),
            ("/verdict/compose_sha256", json!("b".repeat(64))),
            ("/verdict/manifest_trust", json!("untrusted-text")),
            ("/verdict/nonce_hex", json!("b".repeat(64))),
            ("/verdict/spki_bound", json!(false)),
            ("/verdict/channel_bound", json!(false)),
            ("/verdict/foreign", json!(1)),
            ("/push/spki_sha256", json!("c".repeat(64))),
            ("/push/secrets_pushed", json!(1)),
            ("/push/status", json!("starting")),
        ],
    );
    if let Some(first) = previous {
        reject(
            dir,
            &provision,
            &[
                ("/push/token_id", first.clone()),
                ("/verdict/manifest_sha256", json!("d".repeat(64))),
            ],
        );
        reject(dir, &provision, &[("/push/local_h2", json!(!local_h2))]);
        let mut reused = provision.clone();
        reused["verdict"]["spki_sha256"] = json!("1".repeat(64));
        reused["push"]["spki_sha256"] = json!("1".repeat(64));
        assert!(observe(dir, &sample(dir, reused), None, false).contains("rotated guest key"));
    }
    step(dir, &provision, "provisioned");

    verdict["state"] = json!("running");
    verdict["nonce_hex"] = checkpoint(dir)["challenge"].clone();
    let stream = stream_event(dir, &verdict, key, &token_id, local_h2);
    step(
        dir,
        &stream,
        if previous.is_some() {
            "recovered_stream"
        } else {
            "streaming"
        },
    );
    token_id
}

fn stream_event(dir: &Path, verdict: &Value, key: &str, token_id: &Value, local_h2: bool) -> Value {
    let mut stream = json!({"kind":"stream", "verdict":verdict, "response":{
        "peer_spki_sha256":key, "status":200, "chunks":3, "done":true,
        "stream_span_ms":1000, "token_id":token_id
    }});
    let h2 = json!({
        "peer_spki_sha256":key, "token_id":token_id,
        "backend":"miner", "tls":"TLSv1.3", "alpn":"h2",
        "concurrent_streams":[5,7,9], "cancelled":5, "completed":[7,9,11],
        "reused":11, "rejections":[401,421]
    });
    if local_h2 {
        observe(dir, &sample(dir, stream.clone()), None, false);
        stream["response"] = h2;
        reject(
            dir,
            &stream,
            &[
                ("/response/backend", json!("fixture")),
                ("/response/tls", json!("TLSv1.2")),
                ("/response/alpn", json!("http/1.1")),
                ("/response/concurrent_streams", json!([5, 7, 7])),
                ("/response/cancelled", json!(7)),
                ("/response/completed", json!([5, 9, 11])),
                ("/response/reused", json!(9)),
                ("/response/rejections", json!([401, 401])),
            ],
        );
    } else {
        reject(
            dir,
            &stream,
            &[
                ("/response", h2),
                ("/response/stream_span_ms", json!(499)),
                ("/response/done", json!(false)),
            ],
        );
    }
    reject(
        dir,
        &stream,
        &[
            ("/verdict/nonce_hex", token_id.clone()),
            ("/verdict/state", json!("awaiting-secrets")),
            ("/verdict/spki_sha256", json!("d".repeat(64))),
            ("/response/peer_spki_sha256", json!("d".repeat(64))),
            ("/response/token_id", json!("untrusted-text")),
        ],
    );
    stream
}

#[test]
fn reboot_requires_new_attestation_and_rotated_guest_before_recovery() {
    reboot(false);
}

#[test]
fn local_h2_requires_real_miner_report_shape_on_both_boots() {
    reboot(true);
}

fn reboot(local_h2: bool) {
    let dir = start();
    let dir = dir.path();
    let before = config(dir);
    let initial = snapshot(dir, "vm-1");
    observe(dir, &initial, None, true);
    let runtime = json!({"kind":"runtime", "vm_id":"vm-1",
        "compose_sha256_reported":initial["detail"]["app"]["compose_sha256"],
        "evidence_state":"awaiting-secrets"});
    let timeout = json!({"kind":"reboot_timeout", "vm_id":"vm-1"});
    step(dir, &runtime, "awaiting_secrets");
    observe(dir, &sample(dir, timeout.clone()), None, false);
    let first = guest_events(dir, &"1".repeat(64), None, local_h2);
    step(dir, &timeout, "reboot_uncertain");
    observe(dir, &sample(dir, timeout), None, false);
    assert!(command(dir, &[], true).contains("Do not retry"));
    reject(
        dir,
        &runtime,
        &[
            ("/vm_id", json!("vm-2")),
            ("/compose_sha256_reported", json!("e".repeat(64))),
            ("/evidence_state", json!("failed")),
        ],
    );
    step(
        dir,
        &json!({"kind":"runtime","evidence_state":"running"}),
        "reboot_uncertain",
    );
    step(
        dir,
        &json!({"kind":"runtime","evidence_state":"awaiting-secrets","compose_sha256_reported":null}),
        "awaiting_secrets",
    );
    let second = guest_events(dir, &"2".repeat(64), Some(&first), local_h2);
    assert_ne!(first, second);
    assert!(command(dir, &[], true).contains("Simulated recovery verified"));
    unchanged(dir, &before);
}

#[test]
fn cleanup_after_failure_is_single_attempt_and_requires_both_release_reports() {
    let dir = start();
    let dir = dir.path();
    let before = config(dir);
    observe(dir, &snapshot(dir, "vm-1"), None, true);
    let deleted = json!({"kind":"vm_status","vm_id":"vm-1","status":"decommissioned"});
    let released = json!({"kind":"release",
        "vm":{"vm_id":"vm-1","status":"decommissioned","public_ip":null},
        "ip":{"vm_id":"vm-1","public_ip":null}});
    observe(dir, &sample(dir, deleted.clone()), None, false);
    observe(dir, &snapshot(dir, "vm-1"), Some("vm-1"), true);
    observe(dir, &snapshot(dir, "vm-1"), Some("vm-1"), false);
    observe(dir, &sample(dir, released.clone()), None, false);
    let assert_conflict = |mut event: Value, pointer: &str| {
        let state = checkpoint(dir);
        let vm = event.pointer_mut(pointer).expect("VM");
        vm["region"] = state["intent"]["region"].clone();
        vm["placed_region"] = json!("XX");
        assert!(observe(dir, &sample(dir, event), None, false).contains("region"));
        assert_eq!(checkpoint(dir), state);
    };
    assert_conflict(deleted.clone(), "");
    reject(
        dir,
        &deleted,
        &[("/vm_id", json!("vm-2")), ("/status", json!("deleting"))],
    );
    step(
        dir,
        &json!({"kind":"vm_status","vm_id":"vm-1","status":"decommissioning"}),
        "delete_uncertain",
    );
    step(dir, &deleted, "vm_decommissioned");
    assert_conflict(released.clone(), "/vm");
    assert!(command(dir, &[], true).contains("IPv4 release still unconfirmed"));
    for field in ["vm", "ip"] {
        let mut missing = released.clone();
        missing[field]
            .as_object_mut()
            .expect("report")
            .remove("public_ip");
        observe(dir, &sample(dir, missing), None, false);
    }
    reject(
        dir,
        &released,
        &[
            ("/vm/public_ip", json!("invalid")),
            ("/vm/status", json!("running")),
            ("/ip/public_ip", json!("192.0.2.1")),
            ("/vm/vm_id", json!("vm-2")),
            ("/ip/vm_id", json!("vm-2")),
        ],
    );
    let mut pending = released.clone();
    pending["ip"] = json!({"public_ip":{"address":"1.1.1.1","state":"releasing"}});
    step(dir, &pending, "vm_decommissioned");
    pending["ip"] = json!({"public_ip":null});
    step(dir, &pending, "released");
    observe(dir, &sample(dir, released), None, false);
    unchanged(dir, &before);
}

#[test]
fn lease_must_have_been_applied_when_snapshot_was_observed() {
    let dir = start();
    let dir = dir.path();
    observe(dir, &snapshot(dir, "vm-1"), None, true);
    let mut linked = checkpoint(dir);
    let observed = Utc::now().timestamp() - 30;
    linked["issued_at"] = json!(observed - 1);
    fs::write(dir.join(JOURNAL), linked.to_string()).expect("older checkpoint");
    let mut reply = sample(
        dir,
        json!({"kind":"runtime","evidence_state":"awaiting-secrets"}),
    );
    reply["observed_at"] = json!(observed);
    let stamp = |seconds| {
        json!(chrono::DateTime::from_timestamp(seconds, 500_000_000)
            .expect("valid lease timestamp")
            .to_rfc3339())
    };
    reply["allocation"]["ip"]["public_ip"]["applied_at"] = stamp(observed + 1);
    observe(dir, &reply, None, false);
    assert_eq!(linked, checkpoint(dir));
    // The snapshot clock only records whole seconds.
    reply["allocation"]["ip"]["public_ip"]["applied_at"] = stamp(observed);
    observe(dir, &reply, None, true);
    assert_eq!(checkpoint(dir)["state"]["address"], "1.1.1.1");
}

#[test]
fn rehearsal_rejects_placement_conflicts_without_advancing() {
    let temp = start();
    let dir = temp.path();
    let mut first = snapshot(dir, "vm-1");
    let listed = &mut first["apps"][0];
    let region = listed
        .as_object_mut()
        .expect("listed app")
        .remove("region")
        .expect("region");
    listed["placed_region"] = region.clone();
    observe(dir, &first, None, true);
    let linked = checkpoint(dir);
    let mut next = sample(
        dir,
        json!({"kind":"runtime","evidence_state":"awaiting-secrets"}),
    );
    for source in ["/apps/0", "/detail/app", "/allocation/vm"] {
        let mut bad = next.clone();
        bad.pointer_mut(source).expect("record")["placed_region"] = json!("XX");
        observe(dir, &bad, None, false);
        assert_eq!(checkpoint(dir), linked);
    }
    next["allocation"]["vm"]["placed_region"] = region;
    observe(dir, &next, None, true);
}

#[test]
fn pending_or_inconsistent_ipv4_never_advances_guest_checks() {
    let dir = start();
    let dir = dir.path();
    observe(dir, &snapshot(dir, "vm-1"), None, true);
    let initial = checkpoint(dir);
    let event = json!({"kind":"runtime","evidence_state":"awaiting-secrets"});
    let mut sample = sample(dir, event);
    let mut detail = sample["detail"]["app"].clone();
    for field in ["account", "project", "region", "owner_public_hex"] {
        detail.as_object_mut().expect("app").remove(field);
    }
    detail["compose"] = sample["detail"]["compose"].clone();
    detail["public_ip"] = json!("1.1.1.1");
    sample["detail"] = detail;
    for (field, bad) in [
        ("/detail/compose", json!("different")),
        ("/detail/vm_id", json!("other")),
        ("/detail/name", json!("different")),
        ("/detail/compose_sha256", json!("different")),
        ("/detail/public_ip", json!("8.8.8.8")),
        ("/allocation", Value::Null),
        ("/allocation/vm/status", json!("provisioning")),
        ("/allocation/vm/public_ip", Value::Null),
        ("/allocation/vm/vm_id", json!("other")),
        ("/allocation/ip", json!({"vm_id":"other","public_ip":null})),
        ("/allocation/ip/public_ip", Value::Null),
        ("/allocation/ip/public_ip/address", json!("8.8.8.8")),
        ("/allocation/ip/public_ip/state", json!("applying")),
        ("/allocation/ip/public_ip/state", json!("pending")),
        ("/allocation/ip/public_ip/state", json!("revoked")),
        ("/allocation/ip/public_ip/applied_at", Value::Null),
        (
            "/allocation/ip/public_ip/applied_at",
            json!("2100-01-01T12:00:00Z"),
        ),
        (
            "/allocation/ip/public_ip/applied_at",
            json!("2026-01-01T12:00:00"),
        ),
        (
            "/event",
            json!({"kind":"runtime","evidence_state":"awaiting-secrets","compose_sha256":"other"}),
        ),
    ] {
        let mut reply = sample.clone();
        *reply.pointer_mut(field).expect("fixture") = bad;
        observe(dir, &reply, None, false);
        assert_eq!(initial, checkpoint(dir));
    }
    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "192.0.2.1",
        "224.0.0.1",
        "169.254.169.254",
        "168.63.129.16",
        "192.31.196.10",
        "192.52.193.20",
        "192.175.48.32",
    ] {
        let mut reply = sample.clone();
        reply["detail"]["public_ip"] = json!(ip);
        reply["allocation"]["vm"]["public_ip"] = json!(ip);
        reply["allocation"]["ip"]["public_ip"]["address"] = json!(ip);
        observe(dir, &reply, None, false);
        assert_eq!(initial, checkpoint(dir));
    }
    observe(dir, &sample, None, true);
    assert_eq!(checkpoint(dir)["state"]["address"], "1.1.1.1");
}
