#![expect(
    clippy::unwrap_used,
    reason = "test fixtures intentionally fail hard on malformed local values"
)]

use super::*;

const REPORT: &[u8] = include_bytes!("../../../tests/fixtures/near/qwen3.8-27b-report.json");
const MODEL: &str = "Qwen/Qwen3.8-27B";
const NONCE: &str = "50179eae9bc4da8aafba888dbd81330c4a8f5370bf994b95308624bd229f09b1";
const KEY: &str = "89154a43a4";

pub(crate) fn quote_fields(quote_hex: &str) -> QuoteFields {
    let quote = dcap_qvl::quote::Quote::parse(&hex::decode(quote_hex).unwrap()).unwrap();
    QuoteFields::from_td_report(crate::tee_evidence::td_report(&quote.report).unwrap())
}

fn report() -> Report {
    serde_json::from_slice(REPORT).unwrap()
}

fn replicas() -> Vec<ModelAttestation> {
    super::replicas(report().model_attestations.as_deref())
        .unwrap()
        .into_iter()
        .map(|(_, replica)| replica.unwrap())
        .collect()
}

fn deployments() -> &'static Allowlist {
    crate::near_verify::deployment::compiled().unwrap()
}

fn nonce() -> [u8; 32] {
    hex::decode(NONCE).unwrap().try_into().unwrap()
}

fn gateway_spki(report: &Report) -> [u8; 32] {
    decode_hex(&report.gateway_attestation.tls_cert_fingerprint, "spki").unwrap()
}

fn verify(replica: &ModelAttestation) -> Result<VerifiedReplica> {
    verify_replica(
        replica,
        (MODEL, deployments(), &MODEL_KEYS),
        &nonce(),
        &quote_fields(&replica.intel_quote),
        &quote_fields(&replica.compose_manager_attestation.quote),
    )
}

#[test]
fn the_served_gateway_evidence_passes() {
    let report = report();
    let gateway = &report.gateway_attestation;
    let quote = quote_fields(&gateway.intel_quote);
    verify_gateway(gateway, &quote, &nonce(), &gateway_spki(&report)).unwrap();
}

#[test]
fn the_gateway_must_be_on_the_live_tls_key_and_fresh_nonce() {
    let report = report();
    let gateway = &report.gateway_attestation;
    let quote = quote_fields(&gateway.intel_quote);
    assert!(verify_gateway(gateway, &quote, &nonce(), &[1; 32]).is_err());
    assert!(verify_gateway(gateway, &quote, &[1; 32], &gateway_spki(&report)).is_err());
}

#[test]
fn a_gateway_event_log_that_does_not_replay_fails() {
    let mut report = report();
    let EventLog::Json(log) = &report.gateway_attestation.event_log else {
        unreachable!("the gateway serves its log as a string");
    };
    report.gateway_attestation.event_log =
        EventLog::Json(log.replacen("\"system-ready\"", "\"system-readx\"", 1));
    let gateway = &report.gateway_attestation;
    let quote = quote_fields(&gateway.intel_quote);
    let error = verify_gateway(gateway, &quote, &nonce(), &gateway_spki(&report)).unwrap_err();
    assert!(format!("{error:#}").contains("RTMR3"), "{error:#}");
}

#[test]
fn the_served_replicas_pass_only_where_their_log_is_reviewed() {
    let replicas = replicas();
    assert_eq!(replicas.len(), 2);
    let verified = verify(&replicas[1]).unwrap();
    assert!(verified.key.hex().starts_with(KEY));
    assert!(MODEL_LAUNCHER_COMPOSES.contains(&verified.compose_hash.as_str()));
    assert!(
        verified
            .deployed
            .contains("prod/qwen3.8-27b-sglang-tp1.yaml@d6fa6c19"),
        "{}",
        verified.deployed
    );
    // a8a25 ran prod/rotate-compose-manager-token.yaml, which mounts the
    // Docker socket and so is not reviewed.
    let error = verify(&replicas[0]).unwrap_err();
    assert!(format!("{error:#}").contains("unreviewed"), "{error:#}");
}

#[test]
fn a_replica_for_another_model_fails() {
    let replicas = replicas();
    let replica = &replicas[0];
    let quote = quote_fields(&replica.intel_quote);
    let manager = quote_fields(&replica.compose_manager_attestation.quote);
    let error = verify_replica(
        replica,
        ("z-ai/glm-5.3-flash", deployments(), &MODEL_KEYS),
        &nonce(),
        &quote,
        &manager,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("attests model"), "{error:#}");
}

#[test]
fn a_replica_bound_to_another_nonce_or_key_fails() {
    let replicas = replicas();
    let replica = &replicas[0];
    let quote = quote_fields(&replica.intel_quote);
    let manager = quote_fields(&replica.compose_manager_attestation.quote);
    assert!(verify_replica(
        replica,
        (MODEL, deployments(), &MODEL_KEYS),
        &[3; 32],
        &quote,
        &manager
    )
    .is_err());
    let mut swapped = replica.clone();
    let other = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&[5; 32])
            .verifying_key()
            .to_bytes(),
    );
    swapped.signing_public_key.clone_from(&other);
    swapped.signing_address.clone_from(&other);
    let error = verify_replica(
        &swapped,
        (MODEL, deployments(), &[(MODEL, other.as_str())]),
        &nonce(),
        &quote,
        &manager,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("report_data"), "{error:#}");
}

#[test]
fn an_unreviewed_os_image_or_boot_chain_fails() {
    let replicas = replicas();
    let replica = &replicas[0];
    let manager = quote_fields(&replica.compose_manager_attestation.quote);
    for register in [1, 2] {
        let mut quote = quote_fields(&replica.intel_quote);
        quote.rt_mr[register][0] ^= 1;
        let error = verify_replica(
            replica,
            (MODEL, deployments(), &MODEL_KEYS),
            &nonce(),
            &quote,
            &manager,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("do not match OS image"),
            "{error:#}"
        );
    }
    let mut quote = quote_fields(&replica.intel_quote);
    quote.mr_td[0] ^= 1;
    assert!(verify_replica(
        replica,
        (MODEL, deployments(), &MODEL_KEYS),
        &nonce(),
        &quote,
        &manager
    )
    .is_err());
}

#[test]
fn an_unreviewed_launcher_compose_fails() {
    let replicas = replicas();
    let replica = &replicas[0];
    let mut quote = quote_fields(&replica.intel_quote);
    quote.mr_config_id[1] ^= 1;
    let manager = quote_fields(&replica.compose_manager_attestation.quote);
    let error = verify_replica(
        replica,
        (MODEL, deployments(), &MODEL_KEYS),
        &nonce(),
        &quote,
        &manager,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("MRCONFIGID"), "{error:#}");
}

#[test]
fn tampered_compose_manager_actions_fail() {
    let mut replica = replicas()[0].clone();
    replica.compose_manager_attestation.actions[0]["file"] = Value::from("prod/other.yaml");
    let error = verify(&replica).unwrap_err();
    assert!(format!("{error:#}").contains("actions_hash"), "{error:#}");
}

#[test]
fn a_compose_manager_quote_from_another_td_fails() {
    let replicas = replicas();
    let replica = &replicas[0];
    let quote = quote_fields(&replica.intel_quote);
    let mut manager = quote_fields(&replica.compose_manager_attestation.quote);
    manager.rt_mr[0][0] ^= 1;
    let error = verify_replica(
        replica,
        (MODEL, deployments(), &MODEL_KEYS),
        &nonce(),
        &quote,
        &manager,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("not from the replica's TD"),
        "{error:#}"
    );
}

/// Rewrite one runtime event and return the RTMR3 its log now replays to.
fn rewrite_event(log: &mut EventLog, name: &str, payload: &str) -> Register {
    if let EventLog::Json(json) = log {
        *log = EventLog::Entries(serde_json::from_str(json).unwrap());
    }
    let EventLog::Entries(entries) = log else {
        unreachable!("the log was just made inline")
    };
    let mut register: Register = [0; 48];
    for entry in entries.iter_mut().filter(|entry| entry.imr == 3) {
        if entry.event == name {
            entry.event_payload = payload.to_owned();
            entry.digest.clear();
        }
        extend(&mut register, &event_digest(entry).unwrap());
    }
    register
}

#[test]
fn a_compose_manager_from_another_instance_fails() {
    let mut replica = replicas()[0].clone();
    let quote = quote_fields(&replica.intel_quote);
    let mut manager = quote_fields(&replica.compose_manager_attestation.quote);
    let other = hex::encode([7_u8; 20]);
    manager.rt_mr[3] = rewrite_event(
        &mut replica.compose_manager_attestation.event_log,
        "instance-id",
        &other,
    );
    let error = verify_replica(
        &replica,
        (MODEL, deployments(), &MODEL_KEYS),
        &nonce(),
        &quote,
        &manager,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("another instance"),
        "{error:#}"
    );
}

#[test]
fn a_replica_reporting_another_instance_than_its_rtmr3_fails() {
    let mut replica = replicas()[0].clone();
    replica.info.instance_id = hex::encode([7_u8; 20]);
    let error = verify(&replica).unwrap_err();
    assert!(format!("{error:#}").contains("RTMR3 records"), "{error:#}");
}

#[test]
fn the_verified_instance_id_is_the_one_rtmr3_records() {
    let replica = &replicas()[1];
    assert_eq!(
        verify(replica).unwrap().instance_id,
        "0e37e762461970e8e40eb0eaddbb180588524827"
    );
}

#[test]
fn a_replica_without_a_reviewed_deployment_of_the_model_fails() {
    const FLUX: &str = "black-forest-labs/FLUX.2-klein-4B";
    let mut replica = replicas()[1].clone();
    replica.model_name = FLUX.to_owned();
    let error = verify_replica(
        &replica,
        (FLUX, deployments(), &[(FLUX, MODEL_KEYS[0].1)]),
        &nonce(),
        &quote_fields(&replica.intel_quote),
        &quote_fields(&replica.compose_manager_attestation.quote),
    )
    .unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("no retained action deployed"), "{error}");
}

#[test]
fn an_unreviewed_deployment_after_the_serving_one_fails() {
    let mut replica = replicas()[1].clone();
    let quote = quote_fields(&replica.intel_quote);
    let mut manager_quote = quote_fields(&replica.compose_manager_attestation.quote);
    let manager = &mut replica.compose_manager_attestation;
    manager.actions.push(serde_json::json!({
        "action": "compose_up",
        "file": "prod/qwen3.8-27b-sglang-tp1.yaml",
        "file_sha256": "00".repeat(32),
        "services": ["proxy-qwen38-27b"],
    }));
    let actions_hash: [u8; 32] = Sha256::digest(canonical_json(&manager.actions).unwrap()).into();
    manager.actions_hash = hex::encode(actions_hash);
    manager.report_data = None;
    manager_quote.report_data[..32].copy_from_slice(&actions_hash);
    let error = verify_replica(
        &replica,
        (MODEL, deployments(), &MODEL_KEYS),
        &nonce(),
        &quote,
        &manager_quote,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("unreviewed"), "{error:#}");
}

#[test]
fn compose_manager_actions_hash_with_sorted_keys_whatever_their_order() {
    let replicas = replicas();
    let manager = &replicas[0].compose_manager_attestation;
    let mut reordered = manager.actions.clone();
    for action in &mut reordered {
        let Value::Object(fields) = action else {
            continue;
        };
        let reversed: Map<String, Value> = fields
            .iter()
            .rev()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        *fields = reversed;
    }
    assert_eq!(
        canonical_json(&reordered).unwrap(),
        canonical_json(&manager.actions).unwrap()
    );
    assert_eq!(
        hex::encode(Sha256::digest(canonical_json(&reordered).unwrap())),
        manager.actions_hash
    );
}

fn outcome(key: &str, passed: bool) -> (String, Result<VerifiedReplica>) {
    let key_bytes = decode_hex(key, "key").unwrap();
    let result = if passed {
        Ok(VerifiedReplica {
            key: ModelKey::from_bytes(key_bytes).unwrap(),
            instance_id: "i".to_owned(),
            compose_hash: "c".to_owned(),
            deployed: "d".to_owned(),
            expires_at: u64::MAX,
        })
    } else {
        Err(anyhow::anyhow!("replica failed"))
    };
    (key.to_owned(), result)
}

fn key_hex(seed: u8) -> String {
    hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
}

#[test]
fn a_key_is_used_only_if_every_replica_presenting_it_passed() {
    let (first, second) = (key_hex(1), key_hex(2));
    let (selected, _) = select_key(&[outcome(&first, true), outcome(&first, true)], any).unwrap();
    assert_eq!(selected.hex(), first);
    assert!(select_key(
        &[outcome(&first, true), outcome(&first.to_uppercase(), false)],
        any
    )
    .is_err());
    let (selected, _) = select_key(&[outcome(&first, false), outcome(&second, true)], any).unwrap();
    assert_eq!(selected.hex(), second);
    assert!(select_key(&[], any).is_err());
    assert!(select_key(&[outcome(&first, false)], any).is_err());
}

#[test]
fn gpu_evidence_must_carry_the_fresh_nonce_and_one_architecture() {
    let replicas = replicas();
    let replica = &replicas[0];
    let (request, gpus) = gpu_request(replica, &nonce()).unwrap();
    assert_eq!(gpus, 1);
    assert_eq!(request["nonce"], NONCE);
    assert_eq!(request["arch"], "HOPPER");
    assert!(gpu_request(replica, &[2; 32]).is_err());
    let mut mixed = replica.clone();
    let mut payload: Value = serde_json::from_str(&mixed.nvidia_payload).unwrap();
    payload["evidence_list"][0]["arch"] = Value::from("BLACKWELL");
    mixed.nvidia_payload = payload.to_string();
    assert!(gpu_request(&mixed, &nonce()).is_err());
    payload["evidence_list"] = Value::Array(Vec::new());
    mixed.nvidia_payload = payload.to_string();
    assert!(gpu_request(&mixed, &nonce()).is_err());
}

#[test]
fn a_runtime_event_whose_digest_disagrees_with_its_payload_fails() {
    let entry = EventEntry {
        imr: 3,
        event_type: DSTACK_RUNTIME_EVENT,
        digest: hex::encode([0_u8; 48]),
        event: "app-id".to_owned(),
        event_payload: MODEL_APP_ID.to_owned(),
    };
    assert!(event_digest(&entry).is_err());
    let unstated = EventEntry {
        digest: String::new(),
        ..entry
    };
    assert!(event_digest(&unstated).is_ok());
}

#[test]
fn a_repeated_identity_event_fails() {
    let event = |payload: &str| EventEntry {
        imr: 3,
        event_type: DSTACK_RUNTIME_EVENT,
        digest: String::new(),
        event: "app-id".to_owned(),
        event_payload: payload.to_owned(),
    };
    let entries = vec![event(MODEL_APP_ID), event(GATEWAY_APP_ID)];
    let mut register = [0_u8; 48];
    for entry in &entries {
        let mut extend = Sha384::new();
        extend.update(register);
        extend.update(event_digest(entry).unwrap());
        register = extend.finalize().into();
    }
    let error = replay_rtmr3(&EventLog::Entries(entries), &register).unwrap_err();
    assert!(format!("{error:#}").contains("twice"), "{error:#}");
}

fn any(_: &ModelKey) -> bool {
    true
}

#[test]
fn a_key_lasts_only_as_long_as_the_earliest_evidence_behind_it() {
    let (first, second) = (key_hex(1), key_hex(2));
    let expiring = |key: &str, at: u64| {
        let (presented, mut outcome) = outcome(key, true);
        outcome.as_mut().unwrap().expires_at = at;
        (presented, outcome)
    };
    let outcomes = [
        expiring(&first, 500),
        expiring(&second, 100),
        expiring(&first, 300),
    ];
    let (selected, expires_at) = select_key(&outcomes, any).unwrap();
    assert_eq!((selected.hex(), expires_at), (first, 300));
}

#[test]
fn a_revoked_key_gives_way_to_the_next_qualifying_one() {
    let (first, second) = (key_hex(1), key_hex(2));
    let outcomes = [outcome(&first, true), outcome(&second, true)];
    let (revoked, _) = select_key(&outcomes, any).unwrap();
    assert_eq!(revoked.hex(), first);
    let (selected, _) = select_key(&outcomes, |key| *key != revoked).unwrap();
    assert_eq!(selected.hex(), second);
    let error = select_key(&outcomes[..1], |key| *key != revoked).unwrap_err();
    assert!(format!("{error:#}").contains("revoked"), "{error:#}");
}

#[test]
fn of_several_qualifying_keys_the_first_presented_wins() {
    let (first, second) = (key_hex(1), key_hex(2));
    let outcomes = [
        outcome(&second, true),
        outcome(&first, true),
        outcome(&second, true),
    ];
    assert_eq!(select_key(&outcomes, any).unwrap().0.hex(), second);
    let outcomes = [
        outcome(&second, false),
        outcome(&first, true),
        outcome(&second, true),
    ];
    assert_eq!(select_key(&outcomes, any).unwrap().0.hex(), first);
}

fn raw_replicas(entries: &[Value]) -> Box<RawValue> {
    RawValue::from_string(serde_json::to_string(entries).unwrap()).unwrap()
}

#[test]
fn an_incomplete_replica_fails_only_the_key_it_presents() {
    let raw: Vec<Value> = serde_json::from_str(report().model_attestations.unwrap().get()).unwrap();
    let mut incomplete = raw[0].clone();
    incomplete["signing_public_key"] = Value::from(hex::encode([9_u8; 32]));
    incomplete
        .as_object_mut()
        .unwrap()
        .remove("compose_manager_attestation");
    let decoded = super::replicas(Some(&raw_replicas(&[raw[0].clone(), incomplete]))).unwrap();
    assert!(decoded[0].1.is_ok());
    assert_eq!(decoded[1].0, hex::encode([9_u8; 32]));
    assert!(decoded[1].1.is_err());
}

#[test]
fn a_replica_that_cannot_be_tied_to_a_key_fails_the_report() {
    let raw: Vec<Value> = serde_json::from_str(report().model_attestations.unwrap().get()).unwrap();
    for key in [Value::Null, Value::from("not-a-key"), Value::from(7)] {
        let mut entry = raw[0].clone();
        entry["signing_public_key"] = key;
        assert!(super::replicas(Some(&raw_replicas(&[raw[0].clone(), entry]))).is_err());
    }
    assert!(super::replicas(None).is_err());
}

#[test]
fn a_gateway_only_report_omits_its_replicas() {
    let mut report: Value = serde_json::from_slice(REPORT).unwrap();
    report.as_object_mut().unwrap().remove("model_attestations");
    let report: Report = serde_json::from_value(report).unwrap();
    assert!(report.model_attestations.is_none());
}

// When Mark decides on the privileged utilities, re-emit the allow-list and
// update this to the outcome it gives.
#[test]
fn the_captured_qwen_report_fails_closed_with_the_compiled_allow_list() {
    let outcomes: Vec<_> = replicas()
        .iter()
        .map(|replica| (replica.signing_public_key.clone(), verify(replica)))
        .collect();
    let error = select_key(&outcomes, |_| true).unwrap_err();
    assert!(
        format!("{error:#}").contains("unreviewed prod/rotate-compose-manager-token.yaml"),
        "{error:#}"
    );
}

fn runtime_event(name: &str, payload: &str) -> EventEntry {
    EventEntry {
        imr: 3,
        event_type: DSTACK_RUNTIME_EVENT,
        digest: String::new(),
        event: name.to_owned(),
        event_payload: payload.to_owned(),
    }
}

fn replayed(entries: &[EventEntry]) -> Register {
    let mut register = [0_u8; 48];
    for entry in entries {
        let digest = event_digest(entry)
            .or_else(|_| decode_hex(&entry.digest, "stated digest"))
            .unwrap();
        extend(&mut register, &digest);
    }
    register
}

fn key_provider(name: &str, id: &str) -> EventEntry {
    let payload = format!(r#"{{"name":"{name}","id":"{id}"}}"#);
    runtime_event("key-provider", &hex::encode(payload))
}

fn identity_events() -> Vec<EventEntry> {
    let mut entries: Vec<_> = ["app-id", "compose-hash", "instance-id", "os-image-hash"]
        .iter()
        .map(|name| runtime_event(name, "ab"))
        .collect();
    entries.push(key_provider("kms", NEAR_KMS_ROOT));
    entries
}

#[test]
fn a_td_whose_keys_come_from_another_provider_fails() {
    let other_root = NEAR_KMS_ROOT.replace("394a", "394b");
    let no_id = runtime_event("key-provider", &hex::encode(r#"{"name":"kms"}"#));
    for (provider, expected) in [
        (key_provider("kms", &other_root), "not NEAR's KMS"),
        (key_provider("local", NEAR_KMS_ROOT), "not NEAR's KMS"),
        (key_provider("kms", ""), "not NEAR's KMS"),
        (no_id, "not dstack's shape"),
    ] {
        let mut entries = identity_events();
        *entries.last_mut().unwrap() = provider;
        let error =
            replay_rtmr3(&EventLog::Entries(entries.clone()), &replayed(&entries)).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }
}

#[test]
fn an_rtmr3_event_of_another_type_fails_even_when_it_replays() {
    let mut entries = identity_events();
    entries.insert(
        1,
        EventEntry {
            event_type: 1,
            digest: hex::encode([3_u8; 48]),
            ..runtime_event("app-id", "cd")
        },
    );
    let error = replay_rtmr3(&EventLog::Entries(entries.clone()), &replayed(&entries)).unwrap_err();
    assert!(
        format!("{error:#}").contains("unsupported type"),
        "{error:#}"
    );
}

#[test]
fn identity_events_must_each_appear_once_in_order() {
    let entries = identity_events();
    replay_rtmr3(&EventLog::Entries(entries.clone()), &replayed(&entries)).unwrap();
    let mut swapped = identity_events();
    swapped.swap(0, 1);
    let mut missing = identity_events();
    missing.pop();
    let mut repeated = identity_events();
    repeated.push(runtime_event("instance-id", "ef"));
    for (entries, expected) in [
        (swapped, "out of order"),
        (missing, "does not record key-provider"),
        (repeated, "twice"),
    ] {
        let error =
            replay_rtmr3(&EventLog::Entries(entries.clone()), &replayed(&entries)).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }
}

// The quote binds the key, not the model: a gateway relabelling one model's
// genuine evidence as another's is caught by the per-model key pin.
#[test]
fn genuine_evidence_relabelled_as_another_model_fails_on_its_key() {
    let mut replica = replicas().remove(1);
    let quote = quote_fields(&replica.intel_quote);
    let manager = quote_fields(&replica.compose_manager_attestation.quote);
    verify(&replica).unwrap();
    replica.model_name = "z-ai/glm-5.3-flash".to_owned();
    let error = verify_replica(
        &replica,
        ("z-ai/glm-5.3-flash", deployments(), &MODEL_KEYS),
        &nonce(),
        &quote,
        &manager,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("is not NEAR's key for z-ai/glm-5.3-flash"),
        "{error:#}"
    );
}
