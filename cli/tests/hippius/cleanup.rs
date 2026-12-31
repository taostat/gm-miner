use super::{
    canary_command, canary_fixture, config, fs, json, output, resume_canary, unchanged,
    write_config, Path, TempDir, Value,
};

const REMOVE: &[&str] = &[
    "--network",
    "testnet",
    "worker",
    "remove",
    "hip",
    "--delete-canary",
    "vm-1",
    "--yes",
];

fn remove(dir: &Path, success: bool) -> String {
    output(
        &canary_command(dir).args(REMOVE).output().expect("remove"),
        success,
    )
}

fn save(dir: &Path, name: &str, data: &Value) {
    fs::write(dir.join(name), data.to_string()).expect("write fixture");
}

fn linked() -> TempDir {
    let temp = canary_fixture();
    let dir = temp.path();
    output(&resume_canary(dir, &[]), true);
    let worker = &config(dir)["networks"]["testnet"]["hippius_workers"][0];
    save(
        dir,
        "app",
        &json!({"vm_id":"vm-1","name":"hip","region":"NL","compose_sha256":worker["compose_sha256"]}),
    );
    save(
        dir,
        "account",
        &json!({"id":"account","selected_project":"project"}),
    );
    save(
        dir,
        "vm",
        &json!({"vm_id":"vm-1","name":"hip","flavor":"small","region":"NL","status":"running","public_ip":"1.1.1.1"}),
    );
    let req = |method| json!({"method":method, "url":"https://api.hippius.com/api/compute/vms/vm-1/", "account_header":"account", "project_header":"project", "billing_header":null, "body":null});
    save(
        dir,
        "plan",
        &json!({"dry_run":true,"confirmation":true,"requests":[req("GET"),req("DELETE")]}),
    );
    save(
        dir,
        "gone",
        &json!({"vm_id":"vm-1","status":"decommissioned","public_ip":null}),
    );
    save(dir, "ip", &json!({"vm_id":"vm-1","public_ip":null}));
    save(
        dir,
        "runtime",
        &json!({"evidence_state":"awaiting-secrets"}),
    );
    fs::write(dir.join("hippius"),r#"#!/bin/sh
[ "$*" = --version ] && { echo "hippius 0.33.0"; exit 0; }
[ "$1 $2 $3 $4" = "--json --no-input --api-url https://api.hippius.com" ] || exit 42
shift 4
case "$*" in
"account get") /bin/cat account ;;
"--dry-run compute vms delete vm-1 --yes") /bin/cat plan ;;
"compute app-engine apps get vm-1") [ ! -f attempts ] || { : >unexpected; exit 42; }; /bin/cat app ;;
"compute app-engine apps runtime vm-1") /bin/cat runtime ;;
"compute vms get vm-1") if [ -f attempts ]; then /bin/cat gone; else /bin/cat vm; fi ;;
"compute vms delete vm-1 --yes")
 echo sent >>attempts
 /usr/bin/grep -q delete_uncertain config.json || { : >unexpected; exit 42; }
 [ ! -f lost ] || { echo untrusted-text; exit 1; }
 echo '{"vm_id":"vm-1","status":"decommissioning"}' ;;
"compute public-ip get vm-1") /bin/cat ip ;;
*) : >unexpected; exit 42;;
esac"#).expect("stub");
    temp
}

#[test]
fn no_delete_without_explicit_network_name_id_and_confirmation() {
    let temp = linked();
    let dir = temp.path();
    let before = config(dir);
    for args in [
        "--network testnet worker remove hip --delete-canary vm-1",
        "worker remove hip --delete-canary vm-1 --yes",
        "--network mainnet worker remove hip --delete-canary vm-1 --yes",
        "--testnet worker remove legacy --delete-canary vm-1 --yes",
        "--testnet worker remove vm-1 --delete-canary vm-1 --yes",
        "--testnet worker remove hip --delete-canary other --yes",
        "--testnet worker remove hip --delete-canary vm-1 --yes --keep-cvm",
        "--testnet worker remove hip --delete-canary vm-1 --yes --phala-api-key key",
    ] {
        output(
            &canary_command(dir)
                .args(args.split_whitespace())
                .output()
                .expect("refuse"),
            false,
        );
        unchanged(dir, &before);
    }
    for change in ["vm-1", "hip"] {
        let mut bad = before.clone();
        bad["networks"]["testnet"]["workers"][0]["worker_id"] = json!(change);
        write_config(dir, &bad);
        remove(dir, false);
        unchanged(dir, &bad);
    }
    assert!(!dir.join("attempts").exists() && !dir.join("unexpected").exists());
}

#[test]
fn reject_mismatched_identity_placement_and_delete_plan() {
    let temp = linked();
    let dir = temp.path();
    let before = config(dir);
    for (name, field) in [
        ("account", "/selected_project"),
        ("account", "/id"),
        ("app", "/name"),
        ("app", "/vm_id"),
        ("app", "/compose_sha256"),
        ("app", "/region"),
        ("vm", "/name"),
        ("vm", "/vm_id"),
        ("vm", "/flavor"),
        ("vm", "/status"),
        ("plan", "/requests/1/url"),
        ("plan", "/requests/0/account_header"),
        ("plan", "/requests/1/project_header"),
        ("plan", "/requests/1/method"),
    ] {
        let path = dir.join(name);
        let original = fs::read(&path).expect("stub");
        let mut bad: Value = serde_json::from_slice(&original).expect("parse");
        *bad.pointer_mut(field).expect("field") = json!("wrong");
        save(dir, name, &bad);
        remove(dir, false);
        unchanged(dir, &before);
        fs::write(path, original).expect("restore");
    }
    save(
        dir,
        "app",
        &json!({"vm_id":"vm-1","name":"hip","region":"NL","owner_public_hex":"wrong","compose_sha256":before["networks"]["testnet"]["hippius_workers"][0]["compose_sha256"]}),
    );
    remove(dir, false);
    unchanged(dir, &before);
    assert!(!dir.join("attempts").exists() && !dir.join("unexpected").exists());
}

#[test]
fn uncertain_delete_blocks_resume_and_requires_independent_release_reads() {
    let temp = linked();
    let dir = temp.path();
    let before = config(dir);
    fs::write(dir.join("lost"), "").expect("interrupt");
    assert!(remove(dir, false).contains("read-only release check"));
    let pending = config(dir);
    assert_eq!(
        pending["networks"]["testnet"]["hippius_workers"][0]["pending"]["operation"],
        "delete_uncertain"
    );
    for extra in [&[][..], &["--provision-canary"], &["--dist-dir", "export"]] {
        assert!(output(&resume_canary(dir, extra), false).contains("cleanup pending"));
    }
    assert!(!dir.join("export").exists());
    for (file, value) in [
        (
            "gone",
            json!({"vm_id":"vm-1","status":"decommissioning","public_ip":null}),
        ),
        (
            "gone",
            json!({"vm_id":"vm-1","status":"decommissioned","public_ip":"1.1.1.1"}),
        ),
        ("gone", json!({"vm_id":"vm-1","status":"decommissioned"})),
        (
            "gone",
            json!({"vm_id":"vm-2","status":"decommissioned","public_ip":null}),
        ),
        (
            "gone",
            json!({"vm_id":"vm-1","status":"decommissioned","region":"FR","public_ip":null}),
        ),
        (
            "ip",
            json!({"vm_id":"vm-1","public_ip":{"address":"1.1.1.1","state":"applied"}}),
        ),
        ("ip", json!({"vm_id":"vm-2","public_ip":null})),
        ("ip", json!({})),
    ] {
        let original = fs::read(dir.join(file)).expect("fixture");
        save(dir, file, &value);
        remove(dir, false);
        unchanged(dir, &pending);
        fs::write(dir.join(file), original).expect("restore");
    }
    assert!(remove(dir, true).contains("IPv4 released"));
    assert_eq!(
        fs::read_to_string(dir.join("attempts")).expect("count"),
        "sent\n"
    );
    assert!(!dir.join("unexpected").exists());
    let mut expected = before;
    expected["networks"]["testnet"]
        .as_object_mut()
        .expect("network")
        .remove("hippius_workers");
    unchanged(dir, &expected);
}

#[test]
fn delete_ack_is_not_proof_of_release_and_the_worker_lock_prevents_writes() {
    let temp = linked();
    let dir = temp.path();
    let before = config(dir);
    let lock = fs::File::create(dir.join(".canary-hip.lock")).expect("write lock");
    lock.try_lock().expect("lock");
    assert!(remove(dir, false).contains("in progress"));
    assert!(!dir.join("attempts").exists());
    unchanged(dir, &before);
    drop(lock);
    let blocked = dir.join("config.json.tmp");
    fs::create_dir(&blocked).expect("block checkpoint write");
    assert!(remove(dir, false).contains("No delete attempted"));
    assert!(!dir.join("attempts").exists());
    unchanged(dir, &before);
    fs::remove_dir(blocked).expect("allow checkpoint write");
    save(
        dir,
        "ip",
        &json!({"vm_id":"vm-1","public_ip":{"address":"1.1.1.1","state":"applied"}}),
    );
    assert!(remove(dir, false).contains("IPv4 release unconfirmed"));
    assert_eq!(
        config(dir)["networks"]["testnet"]["hippius_workers"][0]["pending"]["operation"],
        "delete_uncertain"
    );
    save(dir, "ip", &json!({"vm_id":"vm-1","public_ip":null}));
    remove(dir, true);
    assert_eq!(
        fs::read_to_string(dir.join("attempts")).expect("count"),
        "sent\n"
    );
    assert!(!dir.join("unexpected").exists());
}

#[test]
fn nested_lease_and_final_release_must_belong_to_the_same_vm() {
    let temp = linked();
    let dir = temp.path();
    let before = config(dir);
    let mut lease = json!({"vm_id":"vm-1", "public_ip":{"vm_id":"vm-other","address":"1.1.1.1",
        "state":"applied","applied_at":"2026-01-01T10:00:00Z"}});
    save(dir, "ip", &lease);
    assert!(remove(dir, false).contains("Unexpected VM"));
    assert!(output(&resume_canary(dir, &["--wait-ip"]), false).contains("Unexpected VM"));
    assert!(!dir.join("attempts").exists());
    unchanged(dir, &before);
    lease["public_ip"]["vm_id"] = json!("vm-1");
    save(dir, "ip", &lease);
    remove(dir, false);
    let saved = config(dir);
    save(dir, "ip", &json!({"vm_id":"vm-1","public_ip":null}));
    for field in [
        "name",
        "owner_public_hex",
        "compose",
        "compose_sha256",
        "flavor",
    ] {
        let mut record = json!({"vm_id":"vm-1","status":"decommissioned","public_ip":null});
        record[field] = json!("changed");
        save(dir, "gone", &record);
        remove(dir, false);
        unchanged(dir, &saved);
    }
    assert_eq!(
        fs::read_to_string(dir.join("attempts")).expect("one delete"),
        "sent\n"
    );
}

#[test]
fn scope_echoes_must_agree_on_inspection_delivery_deletion_and_release() {
    let temp = linked();
    let dir = temp.path();
    let before = config(dir);
    for (name, field) in [
        ("app", "account"),
        ("app", "project_id"),
        ("vm", "project"),
        ("vm", "account_id"),
        ("runtime", "project"),
        ("ip", "account_id"),
    ] {
        let path = dir.join(name);
        let original = fs::read(&path).expect("stub");
        let mut bad: Value = serde_json::from_slice(&original).expect("parse");
        bad[field] = json!("foreign");
        save(dir, name, &bad);
        if matches!(name, "app" | "vm" | "ip") {
            assert!(remove(dir, false).contains("account or project"));
        }
        if matches!(name, "app" | "vm") {
            assert!(output(&resume_canary(dir, &["--provision-canary"]), false)
                .contains("account or project"));
        } else {
            let args = if name == "ip" {
                &["--wait-ip"][..]
            } else {
                &[]
            };
            assert!(output(&resume_canary(dir, args), false).contains("account or project"));
        }
        unchanged(dir, &before);
        fs::write(path, original).expect("restore");
    }
    assert!(!dir.join("attempts").exists() && !dir.join("unexpected").exists());
    save(
        dir,
        "gone",
        &json!({"vm_id":"vm-1","status":"decommissioned","public_ip":null,"project":"project","project_id":"foreign"}),
    );
    assert!(remove(dir, false).contains("account or project"));
    let pending = config(dir);
    save(
        dir,
        "gone",
        &json!({"vm_id":"vm-1","status":"decommissioned","public_ip":null,"project":"project"}),
    );
    save(
        dir,
        "ip",
        &json!({"vm_id":"vm-1","public_ip":null,"account":"foreign"}),
    );
    assert!(remove(dir, false).contains("account or project"));
    unchanged(dir, &pending);
    assert_eq!(
        fs::read_to_string(dir.join("attempts")).expect("count"),
        "sent\n"
    );
    assert!(!dir.join("unexpected").exists());
}
