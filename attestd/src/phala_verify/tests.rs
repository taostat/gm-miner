#![expect(clippy::unwrap_used, reason = "fixture decoding fails the test")]

use std::path::Path;
use std::sync::Mutex;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dcap_qvl::quote::TDReport10;
use dcap_qvl::QuoteCollateralV3;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{json as value, Value};
use sha2::{Digest as _, Sha256};

use super::*;
use crate::jcs;
use crate::phala_verify::event_log::{JsonEvent, MeasuredLog};
use crate::tee_evidence::nras::tests::Signer;

/// When the gateway report was fetched.
const GATEWAY_NOW: u64 = 1_797_340_276;
/// The SHA-256 of `api.redpill.ai`'s TLS SPKI at that time.
const LIVE_SPKI: &str = "08ef73dce9d18eeec450dc0e5dabe1a3da2b1d8f06be83e9f8329574fe507e59";
const GATEWAY_COMPOSE: &str = "86024c7ab23ad594a0dd03dbb89868e028b048f6819f6863c03c7f15acefacc1";
pub(crate) const GLM_SERVED_AT: u64 = 1_797_336_865;
const GLM_ESTABLISHED: u64 = 1_797_333_470;
const GLM_EXPIRES: u64 = 1_797_337_070;
const MEASUREMENTS_SHA256: &str =
    "aa2300c951357ddd465bde63f9ced984e4b6cf964f0185680c73df208ac512fa";
const KMS_LIST: &[u8] = include_bytes!("../../references/phala/kms-2026-12-15.json");
const KMS_LIST_SHA256: &str = "ba2b270ac99f6e711bc972943353243718a0221d46a5c2a1295859a37568cdf2";

/// A stand-in for the on-chain lookup that records what it was asked.
pub(crate) struct OnChain {
    answer: Result<bool, &'static str>,
    queries: Mutex<Vec<ComposeQuery>>,
}

impl OnChain {
    pub(crate) fn answering(answer: Result<bool, &'static str>) -> Self {
        Self {
            answer,
            queries: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn allowing() -> Self {
        Self::answering(Ok(true))
    }

    pub(crate) fn queries(&self) -> Vec<ComposeQuery> {
        self.queries.lock().unwrap().clone()
    }
}

#[async_trait]
impl ComposeAllowList for OnChain {
    async fn is_allowed(&self, query: &ComposeQuery) -> anyhow::Result<bool> {
        self.queries.lock().unwrap().push(*query);
        self.answer.map_err(anyhow::Error::msg)
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/phala");
    std::fs::read(directory.join(name)).unwrap()
}

fn json(name: &str) -> Value {
    serde_json::from_slice(&fixture(name)).unwrap()
}

fn collateral(name: &str) -> QuoteCollateralV3 {
    serde_json::from_slice(&fixture(&format!("{name}-collateral.json"))).unwrap()
}

pub(crate) fn live_spki() -> [u8; 32] {
    bytes(LIVE_SPKI)
}

fn nonce() -> [u8; 32] {
    bytes(
        String::from_utf8(fixture("gateway-nonce.txt"))
            .unwrap()
            .trim(),
    )
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    hex_array("test value", text).unwrap()
}

fn inputs(nonce: &[u8; 32], now: u64) -> GatewayInputs<'_> {
    GatewayInputs {
        nonce,
        connection_spki_sha256: live_spki(),
        collateral: collateral("gateway"),
        now,
    }
}

async fn verify_gateway_with(
    report: &[u8],
    now: u64,
    allow_list: &OnChain,
) -> Result<VerifiedGateway, PhalaError> {
    GatewayReport::parse(report)?
        .verify(inputs(&nonce(), now), allow_list)
        .await
}

pub(crate) async fn gateway_at(now: u64) -> VerifiedGateway {
    let report = fixture("gateway-attestation.json");
    verify_gateway_with(&report, now, &OnChain::allowing())
        .await
        .unwrap()
}

async fn tampered_gateway(edit: impl FnOnce(&mut Value)) -> PhalaError {
    let mut report = json("gateway-attestation.json");
    edit(&mut report);
    let bytes = serde_json::to_vec(&report).unwrap();
    verify_gateway_with(&bytes, GATEWAY_NOW, &OnChain::allowing())
        .await
        .unwrap_err()
}

fn glm() -> &'static Target {
    target("phala/glm-5.3-uncensored").unwrap()
}

fn expectation<'a>(name: &str, model: &'a str, sent_at: u64, now: u64) -> ReceiptExpectation<'a> {
    ReceiptExpectation {
        model,
        connection_spki_sha256: live_spki(),
        sent_at,
        request_sha256: sha256(&fixture(&format!("{name}-request.json"))),
        response_sha256: sha256(&fixture(&format!("{name}-response.json"))),
        now,
    }
}

fn glm_expectation(sent_at: u64, now: u64) -> ReceiptExpectation<'static> {
    expectation("glm", glm().model, sent_at, now)
}

/// The GLM receipt against a gateway attested when the request was sent.
async fn glm_receipt(expected: &ReceiptExpectation<'_>) -> Result<VerifiedReceipt, PhalaError> {
    let gateway = gateway_at(expected.sent_at).await;
    verify_receipt(&fixture("glm-receipt.json"), &gateway, expected)
}

/// The GLM receipt re-signed by `key` after `edit`.
fn signed_glm_receipt(key: &SigningKey, edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut document = json("glm-receipt.json");
    document.as_object_mut().unwrap().remove("signature");
    edit(&mut document);
    let signature = key.sign(jcs::canonical(&document).unwrap().as_bytes());
    document["signature"] = Value::from(hex::encode(signature.to_bytes()));
    serde_json::to_vec(&document).unwrap()
}

/// Re-sign the GLM receipt after `edit` with a test key the gateway lists.
async fn resigned_receipt(edit: impl FnOnce(&mut Value)) -> Result<VerifiedReceipt, PhalaError> {
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut gateway = gateway_at(GLM_SERVED_AT).await;
    gateway.receipt_keys.push(key.verifying_key());
    verify_receipt(
        &signed_glm_receipt(&key, edit),
        &gateway,
        &glm_expectation(GLM_SERVED_AT, GLM_SERVED_AT),
    )
}

fn decoded_evidence(record: &Value) -> Value {
    let data = record["evidence"]["data"].as_str().unwrap();
    let encoded = data.strip_prefix(session::DATA_URI_PREFIX).unwrap();
    serde_json::from_slice(&STANDARD.decode(encoded).unwrap()).unwrap()
}

/// The GLM session with `edit` applied to the record and its decoded
/// evidence, re-encoded under a recomputed session id.
fn resealed(edit: impl FnOnce(&mut Value, &mut Value)) -> (Vec<u8>, String) {
    let mut record = json("glm-session.json");
    let mut evidence = decoded_evidence(&record);
    edit(&mut record, &mut evidence);
    let bytes = serde_json::to_vec(&evidence).unwrap();
    record["evidence"]["data"] = Value::String(format!(
        "{}{}",
        session::DATA_URI_PREFIX,
        STANDARD.encode(bytes)
    ));
    let canonical = jcs::canonical(&record).unwrap();
    let id = hex::encode(sha256(canonical.as_bytes()));
    (canonical.into_bytes(), id)
}

/// A receipt for `model` as verified, naming `session_id` and served at
/// `served_at`.
pub(crate) fn receipt_for(model: &str, session_id: &str, served_at: u64) -> VerifiedReceipt {
    VerifiedReceipt {
        target: target(model).unwrap(),
        session_id: session_id.to_owned(),
        served_at,
    }
}

/// A GLM receipt as verified, naming `session_id` and served at `served_at`.
pub(crate) fn glm_receipt_for(session_id: &str, served_at: u64) -> VerifiedReceipt {
    VerifiedReceipt {
        target: glm(),
        session_id: session_id.to_owned(),
        served_at,
    }
}

pub(crate) struct SessionRun<'a> {
    pub(crate) receipt: VerifiedReceipt,
    pub(crate) now: u64,
    pub(crate) gpus: usize,
    pub(crate) nras_nonce: Option<String>,
    /// Overrides the stand-in GPU verdicts' expiry.
    pub(crate) gpus_expire: Option<u64>,
    pub(crate) allow_list: &'a OnChain,
    pub(crate) cached: Option<&'a VerifiedSession>,
}

async fn verify_session(
    name: &str,
    bytes: &[u8],
    run: &SessionRun<'_>,
) -> Result<VerifiedSession, PhalaError> {
    let session = Session::parse(bytes, &run.receipt)?;
    let request = session.nras_request()?;
    let signer = Signer::new();
    let nonce = run
        .nras_nonce
        .clone()
        .unwrap_or_else(|| request["nonce"].as_str().unwrap().to_owned());
    let response = signer.response_with(&nonce, run.gpus, |claims| {
        if let Some(expires) = run.gpus_expire {
            claims["exp"] = value!(expires);
        }
    });
    let inputs = SessionInputs {
        receipt: &run.receipt,
        collateral: collateral(name),
        nras_response: &response,
        jwks: &signer.jwks,
        now: run.now,
        cached: run.cached,
    };
    session.verify(inputs, run.allow_list).await
}

pub(crate) fn glm_run(allow_list: &OnChain, served_at: u64, now: u64) -> SessionRun<'_> {
    SessionRun {
        receipt: glm_receipt_for(&glm_session_id(), served_at),
        now,
        gpus: 4,
        nras_nonce: None,
        gpus_expire: None,
        allow_list,
        cached: None,
    }
}

pub(crate) async fn glm_session_with(run: &SessionRun<'_>) -> Result<VerifiedSession, PhalaError> {
    verify_session("glm", &fixture("glm-session.json"), run).await
}

async fn glm_session(
    edit: impl FnOnce(&mut Value, &mut Value),
) -> Result<VerifiedSession, PhalaError> {
    let (bytes, id) = resealed(edit);
    let allow_list = OnChain::allowing();
    let run = SessionRun {
        receipt: glm_receipt_for(&id, GLM_SERVED_AT),
        ..glm_run(&allow_list, GLM_SERVED_AT, GLM_SERVED_AT)
    };
    verify_session("glm", &bytes, &run).await
}

pub(crate) fn glm_session_id() -> String {
    hex::encode(sha256(&fixture("glm-session.json")))
}

fn attestation(evidence: &mut Value) -> &mut Value {
    &mut evidence["all_attestations"][0]
}

/// The GLM model CVM's appraised TD report and its parsed event log.
fn glm_measurements() -> (TDReport10, Vec<JsonEvent>) {
    let mut evidence = decoded_evidence(&json("glm-session.json"));
    let attestation = attestation(&mut evidence);
    let quote = cvm::verify_quote(
        attestation["quote"].as_str().unwrap(),
        collateral("glm"),
        GLM_SERVED_AT,
    )
    .unwrap();
    let events =
        serde_json::from_value(attestation["info"]["tcb_info"]["event_log"].clone()).unwrap();
    (quote.td, events)
}

/// The GLM model CVM's served `app_compose` manifest.
fn glm_manifest() -> Value {
    let mut evidence = decoded_evidence(&json("glm-session.json"));
    let compose = attestation(&mut evidence)["info"]["tcb_info"]["app_compose"]
        .as_str()
        .unwrap();
    serde_json::from_str(compose).unwrap()
}

fn response_time(headers: &str) -> u64 {
    let date = headers
        .lines()
        .find_map(|line| line.strip_prefix("date: "))
        .unwrap();
    chrono::DateTime::parse_from_rfc2822(date)
        .unwrap()
        .timestamp()
        .try_into()
        .unwrap()
}

fn rejected_with<T: std::fmt::Debug>(result: Result<T, PhalaError>, prefix: &str) {
    let error = result.unwrap_err();
    let PhalaError::Rejected(detail) = &error else {
        unreachable!("{error}")
    };
    assert!(detail.starts_with(prefix), "{detail}");
}

fn unavailable_with<T: std::fmt::Debug>(result: Result<T, PhalaError>, prefix: &str) {
    let error = result.unwrap_err();
    let PhalaError::Unavailable(detail) = &error else {
        unreachable!("{error}")
    };
    assert!(detail.starts_with(prefix), "{detail}");
}

fn malformed_result<T: std::fmt::Debug>(result: Result<T, PhalaError>) {
    let error = result.unwrap_err();
    assert!(matches!(error, PhalaError::Malformed(_)), "{error}");
}

#[tokio::test]
async fn every_target_verifies_end_to_end_with_simulated_nvidia_verdicts() {
    let mut models = Vec::new();
    let captures = [
        ("glm", 4),
        ("qwen-12af0aa4", 1),
        ("qwen-bb3828dd", 1),
        ("gemma", 1),
        ("deepseek", 2),
    ];
    for (name, gpus) in captures {
        let headers = String::from_utf8(fixture(&format!("{name}-response-headers.txt"))).unwrap();
        let now = response_time(&headers);
        let receipt_json = json(&format!("{name}-receipt.json"));
        let model = receipt_json["model"].as_str().unwrap();
        models.push(target(model).unwrap().model);
        // The captures did not record the send time; served_at bounds it.
        let sent_at = receipt_json["served_at"].as_u64().unwrap();
        let receipt = verify_receipt(
            &fixture(&format!("{name}-receipt.json")),
            &gateway_at(sent_at).await,
            &expectation(name, model, sent_at, now),
        )
        .unwrap();
        let session = fixture(&format!("{name}-session.json"));
        let allow_list = OnChain::allowing();
        let run = SessionRun {
            receipt,
            now,
            gpus,
            nras_nonce: None,
            gpus_expire: None,
            allow_list: &allow_list,
            cached: None,
        };
        let verified = verify_session(name, &session, &run).await.unwrap();
        let record: Value = serde_json::from_slice(&session).unwrap();
        assert_eq!(verified.established_at, record["established_at"], "{name}");
        assert_eq!(verified.deadline, record["expires_at"], "{name}");
        let extra = &record["claims"]["extra"];
        let expected = ComposeQuery {
            chain: Chain::Ethereum,
            app_id: bytes(extra["app_id"].as_str().unwrap()),
            compose_hash: bytes(extra["compose_hash"].as_str().unwrap()),
        };
        assert_eq!(allow_list.queries(), [expected], "{name}");
        if let Some(app) = name.strip_prefix("qwen-") {
            assert!(extra["app_id"].as_str().unwrap().starts_with(app), "{name}");
        }
    }
    models.sort_unstable();
    models.dedup();
    let mut targets = TARGETS.map(|target| target.model);
    targets.sort_unstable();
    assert_eq!(models, targets);
}

#[tokio::test]
async fn the_gateway_asks_its_base_app_about_its_compose() {
    let allow_list = OnChain::allowing();
    let report = fixture("gateway-attestation.json");
    verify_gateway_with(&report, GATEWAY_NOW, &allow_list)
        .await
        .unwrap();
    let expected = ComposeQuery {
        chain: Chain::Base,
        app_id: bytes(GATEWAY_APP.id),
        compose_hash: bytes(GATEWAY_COMPOSE),
    };
    assert_eq!(allow_list.queries(), [expected]);
    assert_eq!(Chain::Base.id(), 8453);
    assert_eq!(Chain::Ethereum.id(), 1);
}

#[tokio::test]
async fn a_compose_the_app_does_not_allow_fails_closed() {
    let report = fixture("gateway-attestation.json");
    let refused = OnChain::answering(Ok(false));
    rejected_with(
        verify_gateway_with(&report, GATEWAY_NOW, &refused).await,
        "app 89c51ab856bee41efe78c40309a4deb277a02a0f does not allow compose hash",
    );
    let refused = OnChain::answering(Ok(false));
    rejected_with(
        glm_session_with(&glm_run(&refused, GLM_SERVED_AT, GLM_SERVED_AT)).await,
        "app 76e3ab15bbe919d7e3080b5fdcb71dcaeac23926 does not allow compose hash",
    );
}

#[tokio::test]
async fn an_unreachable_allow_list_fails_closed() {
    let report = fixture("gateway-attestation.json");
    let unreachable = OnChain::answering(Err("connection refused"));
    unavailable_with(
        verify_gateway_with(&report, GATEWAY_NOW, &unreachable).await,
        "compose allow-list lookup for app 89c51ab856bee41efe78c40309a4deb277a02a0f failed",
    );
    let unreachable = OnChain::answering(Err("connection refused"));
    unavailable_with(
        glm_session_with(&glm_run(&unreachable, GLM_SERVED_AT, GLM_SERVED_AT)).await,
        "compose allow-list lookup for app 76e3ab15bbe919d7e3080b5fdcb71dcaeac23926 failed",
    );
}

#[test]
fn compiled_trust_anchors_are_pinned() {
    assert_eq!(hex::encode(sha256(cvm::REFERENCES)), MEASUREMENTS_SHA256);
    assert_eq!(hex::encode(sha256(KMS_LIST)), KMS_LIST_SHA256);
    let published: Value = serde_json::from_slice(KMS_LIST).unwrap();
    for kms in [&GATEWAY_APP.kms, &glm().apps[0].kms] {
        let listed = published["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["slug"] == kms.slug)
            .unwrap();
        assert_eq!(listed["ca_pubkey"], kms.ca_pubkey);
    }
}

#[tokio::test]
async fn another_nonce_fails_the_gateway_binding() {
    let report = fixture("gateway-attestation.json");
    let result = GatewayReport::parse(&report)
        .unwrap()
        .verify(inputs(&[0; 32], GATEWAY_NOW), &OnChain::allowing())
        .await;
    rejected_with(result, "gateway report_data");
}

#[tokio::test]
async fn a_keyset_other_than_the_attested_one_fails_closed() {
    let error = tampered_gateway(|report| {
        report["attestation"]["workload_keyset"]["not_after"] = Value::from(1);
    })
    .await;
    rejected_with(Err::<(), _>(error), "gateway report_data");
}

#[tokio::test]
async fn a_tampered_gateway_quote_fails_closed() {
    let error = tampered_gateway(|report| {
        let quote = &mut report["attestation"]["evidence"]["quote"];
        let mut bytes = hex::decode(quote.as_str().unwrap()).unwrap();
        // Byte 60 lies in the signed TD report body.
        bytes[60] ^= 1;
        *quote = Value::from(hex::encode(bytes));
    })
    .await;
    rejected_with(Err::<(), _>(error), "TDX quote");
}

#[test]
fn an_outdated_platform_fails_the_appraisal() {
    let report = json("gateway-attestation.json");
    let quote = report["attestation"]["evidence"]["quote"].as_str().unwrap();
    let mut claims = crate::tee_evidence::verify_signature_chain(
        &hex::decode(quote).unwrap(),
        collateral("gateway"),
        GATEWAY_NOW,
    )
    .unwrap();
    claims.platform.tcb_level.tcb_status = dcap_qvl::tcb_info::TcbStatus::OutOfDate;
    rejected_with(
        cvm::appraise(&claims, GATEWAY_NOW).map(|_| ()),
        "TDX appraisal",
    );
}

#[test]
fn expired_intel_collateral_fails_closed() {
    let mut evidence = decoded_evidence(&json("glm-session.json"));
    let quote = attestation(&mut evidence)["quote"]
        .as_str()
        .unwrap()
        .to_owned();
    let verified = cvm::verify_quote(&quote, collateral("glm"), GLM_SERVED_AT).unwrap();
    let late = cvm::verify_quote(&quote, collateral("glm"), verified.collateral_expires);
    let error = late.err().unwrap();
    assert!(
        error.to_string().to_lowercase().contains("expir"),
        "{error}"
    );
}

#[tokio::test]
async fn a_boot_log_that_does_not_replay_fails_closed() {
    let error = tampered_gateway(|report| {
        let field = &mut report["attestation"]["evidence"]["event_log"];
        let mut events: Vec<Value> = serde_json::from_str(field.as_str().unwrap()).unwrap();
        events.retain(|entry| entry["imr"] != 0);
        *field = Value::from(serde_json::to_string(&events).unwrap());
    })
    .await;
    rejected_with(Err::<(), _>(error), "event log does not replay");
}

#[tokio::test]
async fn a_gateway_rtmr3_payload_edit_fails_closed() {
    let error = tampered_gateway(|report| {
        let log = report["attestation"]["evidence"]["event_log"]
            .as_str()
            .unwrap();
        let edited = log.replace(
            "\"event_payload\":\"59a9f570a23db727e5a986e74a1635187cb4aa6a\"",
            "\"event_payload\":\"59a9f570a23db727e5a986e74a1635187cb4aa6b\"",
        );
        assert_ne!(edited, log);
        report["attestation"]["evidence"]["event_log"] = Value::String(edited);
    })
    .await;
    assert_eq!(error, rejected("event instance-id digest"));
}

#[test]
fn unknown_measurements_name_the_registers_that_differ() {
    let (td, events) = glm_measurements();
    let log = MeasuredLog::new(&events).unwrap();
    let mut other_firmware = td;
    other_firmware.mr_td = [0; 48];
    rejected_with(
        cvm::check_workload(&other_firmware, &log, glm().apps).map(|_| ()),
        "unknown measurements: MRTD differ",
    );
    let other_hardware = [td.mr_td, [0; 48], td.rt_mr1, [0; 48]];
    rejected_with(
        cvm::match_reference(&other_hardware).map(|_| ()),
        "unknown measurements: RTMR0, RTMR2 differ",
    );
}

#[test]
fn a_cvm_of_an_app_off_the_list_or_an_empty_list_fails_closed() {
    let (td, events) = glm_measurements();
    let log = MeasuredLog::new(&events).unwrap();
    let other = model_app("0000000000000000000000000000000000000000");
    let glm_app = model_app(glm().apps[0].id);
    rejected_with(
        cvm::check_workload(&td, &log, std::slice::from_ref(&other)).map(|_| ()),
        "measured app-id 76e3ab15bbe919d7e3080b5fdcb71dcaeac23926 is not an approved app",
    );
    rejected_with(
        cvm::check_workload(&td, &log, &[]).map(|_| ()),
        "measured app-id 76e3ab15bbe919d7e3080b5fdcb71dcaeac23926 is not an approved app",
    );
    let listed = [other, glm_app];
    let workload = cvm::check_workload(&td, &log, &listed).unwrap();
    assert_eq!(workload.app, &listed[1]);
}

#[test]
fn every_model_has_an_approved_app_and_qwen_has_two() {
    for target in &TARGETS {
        assert!(!target.apps.is_empty(), "{}", target.model);
    }
    let qwen: Vec<_> = target("phala/qwen4-35b-a3b-uncensored")
        .unwrap()
        .apps
        .iter()
        .map(|app| app.id)
        .collect();
    assert_eq!(
        qwen,
        [
            "12af0aa4f9c0a4ec8564cdbca7479cbf04c5ea97",
            "bb3828ddb275bc5f05802b9b5f9a881539f441c1"
        ]
    );
}

#[test]
fn a_cvm_must_measure_its_apps_kms_once() {
    let (mut td, mut events) = glm_measurements();
    let base_kms = App {
        kms: BASE_KMS,
        ..model_app(glm().apps[0].id)
    };
    let log = MeasuredLog::new(&events).unwrap();
    rejected_with(
        cvm::check_workload(&td, &log, std::slice::from_ref(&base_kms)).map(|_| ()),
        "key provider is not Phala's base KMS",
    );
    event_log::tests::set_runtime_events(&mut events, "key-provider", &[]);
    let log = MeasuredLog::new(&events).unwrap();
    td.rt_mr3 = log.registers()[3];
    let missing = cvm::check_workload(&td, &log, glm().apps).map(|_| ());
    assert_eq!(
        missing,
        Err(malformed("key-provider must be measured once"))
    );
}

#[test]
fn an_unpublished_or_local_key_provider_fails_closed() {
    let ca = FAST_ETH_KMS.ca_pubkey;
    let local = format!(r#"{{"name":"local","id":"{ca}"}}"#);
    for payload in [local.as_str(), r#"{"name":"kms","id":"00"}"#, "invalid"] {
        rejected_with(
            cvm::require_key_provider(payload.as_bytes(), &FAST_ETH_KMS),
            "key provider is not Phala's fast-eth KMS",
        );
    }
    let published = format!(r#"{{"name":"kms","id":"{ca}"}}"#);
    cvm::require_key_provider(published.as_bytes(), &FAST_ETH_KMS).unwrap();
}

#[tokio::test]
async fn a_tls_key_other_than_the_connections_fails_closed() {
    let report = fixture("gateway-attestation.json");
    let nonce = nonce();
    let other_connection = GatewayInputs {
        connection_spki_sha256: [7; 32],
        ..inputs(&nonce, GATEWAY_NOW)
    };
    let result = GatewayReport::parse(&report)
        .unwrap()
        .verify(other_connection, &OnChain::allowing())
        .await;
    rejected_with(result, "connection TLS key");
}

#[tokio::test]
async fn an_expired_keyset_fails_closed() {
    let not_after = json("gateway-attestation.json")["attestation"]["workload_keyset"]["not_after"]
        .as_u64()
        .unwrap();
    let report = fixture("gateway-attestation.json");
    let result = verify_gateway_with(&report, not_after, &OnChain::allowing()).await;
    assert_eq!(result.err(), Some(rejected("gateway keyset expired")));
}

#[tokio::test]
async fn a_renewed_gateway_result_must_attest_the_same_keyset() {
    let first = gateway_at(GLM_SERVED_AT).await;
    let renewed = gateway_at(GLM_SERVED_AT + 200).await;
    assert!(first.same_keyset(&renewed));
    let mut other = renewed.clone();
    other.receipt_keys.pop();
    assert!(!first.same_keyset(&other));
    let mut later = renewed;
    later.keyset_not_after += 1;
    assert!(!first.same_keyset(&later));
}

#[tokio::test]
async fn a_gateway_result_covers_its_connection_for_the_ttl() {
    let gateway = gateway_at(GLM_SERVED_AT).await;
    assert_eq!(gateway.valid_until(), GLM_SERVED_AT + gateway::GATEWAY_TTL);
    let receipt = fixture("glm-receipt.json");
    let mut other_connection = glm_expectation(GLM_SERVED_AT, GLM_SERVED_AT);
    other_connection.connection_spki_sha256 = [7; 32];
    rejected_with(
        verify_receipt(&receipt, &gateway, &other_connection),
        "request connection is not the attested one",
    );
    for sent_at in [GLM_SERVED_AT - 1, gateway.valid_until()] {
        rejected_with(
            verify_receipt(&receipt, &gateway, &glm_expectation(sent_at, sent_at)),
            "request sent outside the gateway result's validity",
        );
    }
}

#[tokio::test]
async fn a_request_sent_after_the_verification_time_fails_closed() {
    rejected_with(
        glm_receipt(&glm_expectation(GLM_SERVED_AT + 1, GLM_SERVED_AT)).await,
        "request sent after the verification time",
    );
}

#[tokio::test]
async fn a_tampered_receipt_fails_the_signature() {
    let mut receipt = json("glm-receipt.json");
    receipt["event_log"][4]["model_id"] = Value::from("z-ai/glm-5.3");
    let error = verify_receipt(
        &serde_json::to_vec(&receipt).unwrap(),
        &gateway_at(GLM_SERVED_AT).await,
        &glm_expectation(GLM_SERVED_AT, GLM_SERVED_AT),
    );
    assert_eq!(error.err(), Some(rejected("receipt signature")));
}

#[tokio::test]
async fn a_receipt_any_listed_key_signed_verifies() {
    let receipt = resigned_receipt(|_| {}).await.unwrap();
    assert_eq!(receipt.session_id(), glm_session_id());
}

#[tokio::test]
async fn a_receipt_served_after_the_keyset_expiry_fails_closed() {
    let mut gateway = gateway_at(GLM_SERVED_AT).await;
    gateway.keyset_not_after = GLM_SERVED_AT;
    let result = verify_receipt(
        &fixture("glm-receipt.json"),
        &gateway,
        &glm_expectation(GLM_SERVED_AT, GLM_SERVED_AT),
    );
    assert_eq!(result.err(), Some(rejected("gateway keyset expired")));
}

#[tokio::test]
async fn served_at_must_fall_between_send_and_now_within_the_skew() {
    let skew = receipt::SERVED_AT_SKEW;
    let late_answer = glm_receipt(&glm_expectation(GLM_SERVED_AT, GLM_SERVED_AT + 3_600)).await;
    assert_eq!(late_answer.unwrap().served_at, GLM_SERVED_AT);
    for at in [GLM_SERVED_AT - skew, GLM_SERVED_AT + skew] {
        glm_receipt(&glm_expectation(at, at)).await.unwrap();
    }
    for at in [GLM_SERVED_AT - skew - 1, GLM_SERVED_AT + skew + 1] {
        rejected_with(
            glm_receipt(&glm_expectation(at, at)).await,
            "receipt served_at outside the request window",
        );
    }
}

#[tokio::test]
async fn a_receipt_for_an_unknown_or_other_model_fails_closed() {
    let unknown = expectation("glm", "z-ai/glm-5.3", GLM_SERVED_AT, GLM_SERVED_AT);
    rejected_with(glm_receipt(&unknown).await, "unknown model z-ai/glm-5.3");
    let other = expectation(
        "glm",
        "phala/qwen4-35b-a3b-uncensored",
        GLM_SERVED_AT,
        GLM_SERVED_AT,
    );
    assert_eq!(
        glm_receipt(&other).await.err(),
        Some(rejected("receipt model"))
    );
}

#[tokio::test]
async fn a_body_other_than_the_receipted_one_fails_closed() {
    let mut expected = glm_expectation(GLM_SERVED_AT, GLM_SERVED_AT);
    expected.request_sha256 = sha256(b"{}");
    rejected_with(
        glm_receipt(&expected).await,
        "receipt request.received body hash",
    );
    let mut expected = glm_expectation(GLM_SERVED_AT, GLM_SERVED_AT);
    expected.response_sha256 = sha256(b"{}");
    rejected_with(
        glm_receipt(&expected).await,
        "receipt response.returned body hash",
    );
}

#[tokio::test]
async fn each_receipt_event_must_appear_once() {
    for index in [0, 4, 6] {
        let removed = resigned_receipt(|receipt| {
            receipt["event_log"].as_array_mut().unwrap().remove(index);
        })
        .await;
        rejected_with(removed, "receipt must have one");
        let repeated = resigned_receipt(|receipt| {
            let events = receipt["event_log"].as_array_mut().unwrap();
            events.push(events[index].clone());
        })
        .await;
        rejected_with(repeated, "receipt must have one");
    }
}

#[tokio::test]
async fn the_upstream_check_must_verify_the_targets_model_and_name_a_session() {
    let failed =
        resigned_receipt(|receipt| receipt["event_log"][4]["result"] = value!("failed")).await;
    assert_eq!(
        failed.err(),
        Some(rejected("upstream check did not verify"))
    );
    let other =
        resigned_receipt(|receipt| receipt["event_log"][4]["model_id"] = value!("z-ai/glm-5.3"))
            .await;
    assert_eq!(other.err(), Some(rejected("upstream model")));
    for session_id in [Value::Null, value!(""), value!("A".repeat(64))] {
        let result =
            resigned_receipt(|receipt| receipt["event_log"][4]["session_id"] = session_id).await;
        malformed_result(result);
    }
}

#[test]
fn a_session_other_than_the_receipted_one_fails_closed() {
    let receipt = glm_receipt_for(&"0".repeat(64), GLM_SERVED_AT);
    let result = Session::parse(&fixture("glm-session.json"), &receipt).map(|_| ());
    assert_eq!(
        result,
        Err(rejected("session record does not hash to its id"))
    );
}

#[test]
fn a_gateway_report_without_its_attestation_fields_is_malformed() {
    malformed_result(GatewayReport::parse(br#"{"attestation":{}}"#).map(|_| ()));
}

#[tokio::test]
async fn session_evidence_without_its_fields_is_malformed() {
    let result = glm_session(|_, evidence| *evidence = value!({})).await;
    malformed_result(result);
}

#[tokio::test]
async fn a_session_must_hold_one_attestation() {
    let result = glm_session(|_, evidence| evidence["all_attestations"] = value!([])).await;
    malformed_result(result);
}

#[tokio::test]
async fn a_session_covers_receipts_served_within_an_hour_and_the_provider_deadline() {
    let allow_list = OnChain::allowing();
    let verified = glm_session_with(&glm_run(&allow_list, GLM_SERVED_AT, GLM_SERVED_AT))
        .await
        .unwrap();
    assert_eq!(verified.established_at, GLM_ESTABLISHED);
    assert_eq!(verified.deadline, GLM_EXPIRES);
    let long_after = GLM_EXPIRES + 3_600;
    glm_session_with(&glm_run(&allow_list, GLM_EXPIRES - 1, long_after))
        .await
        .unwrap();
    for served_at in [GLM_ESTABLISHED - 1, GLM_EXPIRES] {
        rejected_with(
            glm_session_with(&glm_run(&allow_list, served_at, GLM_SERVED_AT)).await,
            "receipt served outside the session window",
        );
    }
    let longer = glm_session(|record, _| record["expires_at"] = value!(GLM_EXPIRES + 120)).await;
    assert_eq!(longer.unwrap().deadline, GLM_EXPIRES);
    let shorter = glm_session(|record, _| record["expires_at"] = value!(GLM_SERVED_AT + 1)).await;
    assert_eq!(shorter.unwrap().deadline, GLM_SERVED_AT + 1);
}

#[tokio::test]
async fn a_cached_session_covers_only_its_own_receipts_while_appraised() {
    let allow_list = OnChain::allowing();
    let verified = glm_session_with(&glm_run(&allow_list, GLM_SERVED_AT, GLM_SERVED_AT))
        .await
        .unwrap();
    let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT + 1);
    verified.covers(&receipt, GLM_SERVED_AT + 1).unwrap();
    let other_session = glm_receipt_for(&"0".repeat(64), GLM_SERVED_AT);
    let other_model = VerifiedReceipt {
        target: target("phala/qwen4-35b-a3b-uncensored").unwrap(),
        ..receipt.clone()
    };
    for receipt in [other_session, other_model] {
        assert_eq!(
            verified.covers(&receipt, GLM_SERVED_AT),
            Err(CoverageError::Reject(
                "receipt names another session or model"
            ))
        );
    }
    assert_eq!(
        verified.covers(&receipt, verified.evidence_expires_at),
        Err(CoverageError::Reverify("session appraisal expired"))
    );
}

#[tokio::test]
async fn a_request_nonce_other_than_the_quoted_one_fails_closed() {
    let result = glm_session(|_, evidence| {
        attestation(evidence)["request_nonce"] = Value::from("11".repeat(32));
    })
    .await;
    assert_eq!(result, Err(rejected("session report_data")));
}

#[tokio::test]
async fn a_channel_binding_other_than_the_attested_key_fails_closed() {
    let other = glm_session(|record, _| {
        record["channel_binding"][0]["spki_sha256"] = Value::from("44".repeat(32));
    })
    .await;
    assert_eq!(
        other,
        Err(rejected("channel binding is not the attested TLS key"))
    );
    let none = glm_session(|record, _| record["channel_binding"] = value!([])).await;
    assert_eq!(none, Err(rejected("session must have one channel binding")));
}

#[tokio::test]
async fn a_session_rtmr3_payload_edit_fails_closed() {
    let result = glm_session(|_, evidence| {
        let events = &mut attestation(evidence)["info"]["tcb_info"]["event_log"];
        let instance = events
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|event| event["event"] == "instance-id")
            .unwrap();
        instance["event_payload"] = Value::from("00");
    })
    .await;
    assert_eq!(result, Err(rejected("event instance-id digest")));
}

#[tokio::test]
async fn a_served_app_compose_other_than_the_measured_one_fails_closed() {
    let result = glm_session(|_, evidence| {
        let compose = &mut attestation(evidence)["info"]["tcb_info"]["app_compose"];
        let edited = format!("{} ", compose.as_str().unwrap());
        *compose = Value::String(edited);
    })
    .await;
    assert_eq!(
        result,
        Err(rejected(
            "served app_compose does not hash to the measured compose hash"
        ))
    );
}

#[tokio::test]
async fn gpu_evidence_short_of_the_measured_gpus_fails_closed() {
    let result = glm_session(|_, evidence| {
        let field = &mut attestation(evidence)["nvidia_payload"];
        let mut payload: Value = serde_json::from_str(field.as_str().unwrap()).unwrap();
        payload["evidence_list"].as_array_mut().unwrap().pop();
        *field = Value::from(payload.to_string());
    })
    .await;
    assert_eq!(
        result,
        Err(rejected("GPU evidence does not cover the measured GPUs"))
    );
}

#[test]
fn gpu_evidence_must_be_blackwell() {
    let (bytes, id) = resealed(|_, evidence| {
        let field = &mut attestation(evidence)["nvidia_payload"];
        let mut payload: Value = serde_json::from_str(field.as_str().unwrap()).unwrap();
        payload["evidence_list"][0]["arch"] = value!("HOPPER");
        *field = Value::from(payload.to_string());
    });
    let session = Session::parse(&bytes, &glm_receipt_for(&id, GLM_SERVED_AT)).unwrap();
    rejected_with(session.nras_request(), "GPU evidence");
}

#[tokio::test]
async fn an_nras_verdict_for_another_nonce_or_fewer_gpus_fails_closed() {
    let allow_list = OnChain::allowing();
    let other_nonce = SessionRun {
        nras_nonce: Some("33".repeat(32)),
        ..glm_run(&allow_list, GLM_SERVED_AT, GLM_SERVED_AT)
    };
    rejected_with(glm_session_with(&other_nonce).await, "NVIDIA NRAS");
    let fewer = SessionRun {
        gpus: 3,
        ..glm_run(&allow_list, GLM_SERVED_AT, GLM_SERVED_AT)
    };
    rejected_with(glm_session_with(&fewer).await, "NVIDIA NRAS");
}

/// The GLM `app_compose` with `from` replaced by `to` in its docker compose.
fn glm_compose_with(from: &str, to: &str) -> String {
    let mut manifest = glm_manifest();
    let compose = manifest["docker_compose_file"].as_str().unwrap();
    assert!(compose.contains(from), "{from}");
    manifest["docker_compose_file"] = Value::String(compose.replacen(from, to, 1));
    manifest.to_string()
}

/// Check the GLM compose edited as [`glm_compose_with`], under its own hash.
fn glm_weights_after(from: &str, to: &str) -> Result<(), PhalaError> {
    weights_of(&glm_compose_with(from, to), glm())
}

fn weights_of(app_compose: &str, target: &Target) -> Result<(), PhalaError> {
    weights::check_served_weights(app_compose, &sha256(app_compose.as_bytes()), target)
}

const GLM_SERVED_NAME: &str = "--served-model-name, z-ai/glm-5.3,";
const GLM_MODEL_PATH: &str = "--model-path, \"/hub/models--nvidia--GLM-5.3-NVFP4/snapshots/";
const GLM_LORA: &str = "--lora-paths, \"unc=";

#[test]
fn every_target_pins_the_weights_its_compose_serves() {
    for (name, model) in [
        ("glm", "phala/glm-5.3-uncensored"),
        ("qwen-12af0aa4", "phala/qwen4-35b-a3b-uncensored"),
        ("qwen-bb3828dd", "phala/qwen4-35b-a3b-uncensored"),
        ("gemma", "phala/gemma-4-26b-a4b-uncensored"),
        ("deepseek", "phala/deepseek-v4.1-flash-1017-uncensored"),
    ] {
        let evidence = decoded_evidence(&json(&format!("{name}-session.json")));
        let compose = evidence["all_attestations"][0]["info"]["tcb_info"]["app_compose"]
            .as_str()
            .unwrap();
        weights_of(compose, target(model).unwrap()).unwrap();
    }
}

#[test]
fn weights_other_than_the_pinned_revisions_fail_closed() {
    let base = "e3b8f9f2fad29727dfa95e766c5cac18ea1414bf\",\n      --served";
    for (from, to, expected) in [
        (
            base,
            "main\",\n      --served",
            "--model-path /hub/models--nvidia--GLM-5.3-NVFP4/snapshots/main is not",
        ),
        (
            "unc=/hub/models--PhalaCloud--GLM-5.3-NVFP4-Uncensored-LoRA/snapshots/3b7a",
            "unc=/hub/models--PhalaCloud--GLM-5.3-NVFP4-Uncensored-LoRA/snapshots/0b7a",
            "--lora-paths /hub/models--PhalaCloud--GLM-5.3-NVFP4-Uncensored-LoRA/snapshots/0b7a",
        ),
        (
            GLM_MODEL_PATH,
            "--weights, \"",
            "no --model-path for nvidia/GLM-5.3-NVFP4",
        ),
        (
            GLM_LORA,
            "--lora-paths, \"other=",
            "no --lora-paths for PhalaCloud",
        ),
    ] {
        rejected_with(glm_weights_after(from, to), expected);
    }
}

#[test]
fn an_engine_named_ambiguously_fails_closed() {
    let twice = format!("{GLM_SERVED_NAME}\n      {GLM_SERVED_NAME}");
    let two_adapters = format!("{GLM_LORA}unc=/x\", \"unc=");
    for (from, to, expected) in [
        (
            GLM_SERVED_NAME,
            "--served-model-name=z-ai/glm-5.3,",
            "--served-model-name is set ambiguously",
        ),
        (
            GLM_SERVED_NAME,
            twice.as_str(),
            "--served-model-name is set ambiguously",
        ),
        (
            GLM_MODEL_PATH,
            "--model, \"/hub/models--nvidia--GLM-5.3-NVFP4/snapshots/",
            "--model-path is set ambiguously",
        ),
        (
            GLM_LORA,
            two_adapters.as_str(),
            "--lora-paths names unc twice",
        ),
        (
            GLM_SERVED_NAME,
            "--served-model-name, other,",
            "docker compose must name z-ai/glm-5.3 in exactly one service",
        ),
        (
            "  haproxy-glm53:\n",
            "  second:\n    command: [--served-model-name, z-ai/glm-5.3]\n  haproxy-glm53:\n",
            "docker compose must name z-ai/glm-5.3 in exactly one service",
        ),
        (
            GLM_SERVED_NAME,
            "--chat-template-name, z-ai/glm-5.3,",
            "the service naming z-ai/glm-5.3 does not serve it",
        ),
    ] {
        rejected_with(glm_weights_after(from, to), expected);
    }
}

#[test]
fn compose_features_that_hide_a_service_fail_closed() {
    let engine = "  sglang-glm53:\n";
    for (from, to, expected) in [
        (
            engine,
            "  sglang-glm53:\n    extends: haproxy-glm53\n",
            "docker compose service uses extends",
        ),
        (
            "x-logging: &logging",
            "include: [other.yaml]\nx-logging: &logging",
            "docker compose uses include",
        ),
        (
            "x-logging: &logging",
            "x-merged: {<<: {a: b}}\nx-logging: &logging",
            "docker compose uses a merge key",
        ),
        (
            "--host, \"0.0.0.0\",",
            "--host, \"${HOST}\",",
            "docker compose interpolates a service argument",
        ),
        (
            "    command: [\n      sglang, serve,",
            "    command: \"sglang serve z-ai/glm-5.3\"\n    x-list: [\n      sglang, serve,",
            "the service naming z-ai/glm-5.3 has no command list",
        ),
    ] {
        let result = glm_weights_after(from, to);
        rejected_with(result, expected);
    }
}

#[test]
fn a_compose_that_does_not_parse_as_expected_fails_closed() {
    let mut manifest = glm_manifest();
    manifest["runner"] = value!("bash");
    rejected_with(
        weights_of(&manifest.to_string(), glm()),
        "app_compose runner is not docker-compose",
    );
    for compose in [
        "a: [",
        "a: 1\n---\nb: 2\n",
        "a: 1\na: 2\n",
        "services: []\n",
        "services: {s: {command: [[a]]}}\n",
        "services: {s: {command: [!reset a]}}\n",
    ] {
        let mut manifest = glm_manifest();
        manifest["docker_compose_file"] = value!(compose);
        malformed_result(weights_of(&manifest.to_string(), glm()));
    }
    let mut manifest = glm_manifest();
    manifest
        .as_object_mut()
        .unwrap()
        .remove("docker_compose_file");
    malformed_result(weights_of(&manifest.to_string(), glm()));
}

#[tokio::test]
async fn a_receipt_signature_that_does_not_decode_fails_closed() {
    for signature in [None, Some(value!("zz")), Some(value!("00"))] {
        let mut receipt = json("glm-receipt.json");
        match signature {
            Some(signature) => receipt["signature"] = signature,
            None => {
                receipt.as_object_mut().unwrap().remove("signature");
            }
        }
        let result = verify_receipt(
            &serde_json::to_vec(&receipt).unwrap(),
            &gateway_at(GLM_SERVED_AT).await,
            &glm_expectation(GLM_SERVED_AT, GLM_SERVED_AT),
        );
        malformed_result(result);
    }
}

#[test]
fn session_evidence_that_does_not_decode_fails_closed() {
    for data in [
        "data:text/plain;base64,e30=",
        "data:application/json;base64,!!",
        "data:application/json;base64,bm90IGpzb24=",
    ] {
        let mut record = json("glm-session.json");
        record["evidence"]["data"] = value!(data);
        let canonical = jcs::canonical(&record).unwrap();
        let receipt = glm_receipt_for(&hex::encode(sha256(canonical.as_bytes())), GLM_SERVED_AT);
        malformed_result(Session::parse(canonical.as_bytes(), &receipt).map(|_| ()));
    }
}

#[test]
fn empty_gpu_evidence_fails_before_nras() {
    let (bytes, id) = resealed(|_, evidence| {
        let field = &mut attestation(evidence)["nvidia_payload"];
        let mut payload: Value = serde_json::from_str(field.as_str().unwrap()).unwrap();
        payload["evidence_list"] = value!([]);
        *field = Value::from(payload.to_string());
    });
    let session = Session::parse(&bytes, &glm_receipt_for(&id, GLM_SERVED_AT)).unwrap();
    rejected_with(session.nras_request(), "GPU evidence is empty");
}

#[test]
fn a_compose_hash_that_is_not_32_bytes_fails_closed() {
    let (mut td, mut events) = glm_measurements();
    event_log::tests::set_runtime_events(&mut events, "compose-hash", &[&[0; 31]]);
    let log = MeasuredLog::new(&events).unwrap();
    td.rt_mr3 = log.registers()[3];
    malformed_result(cvm::check_workload(&td, &log, glm().apps).map(|_| ()));
}

#[tokio::test]
async fn a_receipt_with_a_duplicate_key_fails_closed() {
    let receipt = String::from_utf8(fixture("glm-receipt.json")).unwrap();
    let duplicated = receipt.replacen('{', r#"{"model":"z-ai/glm-5.3","#, 1);
    let result = verify_receipt(
        duplicated.as_bytes(),
        &gateway_at(GLM_SERVED_AT).await,
        &glm_expectation(GLM_SERVED_AT, GLM_SERVED_AT),
    );
    malformed_result(result);
}

#[tokio::test]
async fn a_receipt_that_is_not_an_object_fails_closed() {
    let result = verify_receipt(
        b"[]",
        &gateway_at(GLM_SERVED_AT).await,
        &glm_expectation(GLM_SERVED_AT, GLM_SERVED_AT),
    );
    malformed_result(result);
}

#[tokio::test]
async fn verification_checks_gpu_evidence_without_the_request_builder() {
    let (bytes, id) = resealed(|_, evidence| {
        let field = &mut attestation(evidence)["nvidia_payload"];
        let mut payload: Value = serde_json::from_str(field.as_str().unwrap()).unwrap();
        payload["evidence_list"][0]["arch"] = value!("HOPPER");
        *field = Value::from(payload.to_string());
    });
    let session = Session::parse(&bytes, &glm_receipt_for(&id, GLM_SERVED_AT)).unwrap();
    let signer = Signer::new();
    let nonce = decoded_evidence(&serde_json::from_slice(&bytes).unwrap())["all_attestations"][0]
        ["request_nonce"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = signer.response(&nonce, 4);
    let inputs = SessionInputs {
        receipt: &glm_receipt_for(&id, GLM_SERVED_AT),
        collateral: collateral("glm"),
        nras_response: &response,
        jwks: &signer.jwks,
        now: GLM_SERVED_AT,
        cached: None,
    };
    rejected_with(
        session.verify(inputs, &OnChain::allowing()).await,
        "GPU evidence",
    );
}

#[tokio::test]
async fn a_caller_can_check_a_connection_before_sending() {
    let gateway = gateway_at(GLM_SERVED_AT).await;
    gateway.check_request(&live_spki(), GLM_SERVED_AT).unwrap();
    rejected_with(
        gateway.check_request(&[7; 32], GLM_SERVED_AT),
        "request connection is not the attested one",
    );
}

#[tokio::test]
async fn a_cached_session_lapses_with_its_earliest_appraisal() {
    let mut evidence = decoded_evidence(&json("glm-session.json"));
    let quote = attestation(&mut evidence)["quote"]
        .as_str()
        .unwrap()
        .to_owned();
    let collateral_expires = cvm::verify_quote(&quote, collateral("glm"), GLM_SERVED_AT)
        .unwrap()
        .collateral_expires;
    let gpus_expire = GLM_SERVED_AT + 100;
    let allow_list = OnChain::allowing();
    for (gpus_expire, deadline) in [(None, collateral_expires), (Some(gpus_expire), gpus_expire)] {
        let run = SessionRun {
            gpus_expire,
            ..glm_run(&allow_list, GLM_SERVED_AT, GLM_SERVED_AT)
        };
        let mut verified = glm_session_with(&run).await.unwrap();
        verified
            .refresh_allow_list(&allow_list, deadline - 1)
            .await
            .unwrap();
        verified.covers(&run.receipt, deadline - 1).unwrap();
        assert_eq!(
            verified.covers(&run.receipt, deadline),
            Err(CoverageError::Reverify("session appraisal expired"))
        );
    }
}

#[test]
fn a_model_name_inside_a_longer_name_is_another_model() {
    let mini =
        "  second:\n    command: [--served-model-name, z-ai/glm-5.3-mini]\n  haproxy-glm53:\n";
    weights_of(&glm_compose_with("  haproxy-glm53:\n", mini), glm()).unwrap();
}

#[test]
fn a_request_nonce_that_is_not_32_hex_bytes_fails_at_parse() {
    let (bytes, id) = resealed(|_, evidence| {
        attestation(evidence)["request_nonce"] = value!("zz");
    });
    let result = Session::parse(&bytes, &glm_receipt_for(&id, GLM_SERVED_AT));
    malformed_result(result.map(|_| ()));
}

#[test]
fn a_quote_that_is_not_hex_fails_closed() {
    malformed_result(cvm::verify_quote("zz", collateral("glm"), GLM_SERVED_AT).map(|_| ()));
}

#[tokio::test]
async fn a_keyset_without_receipt_keys_fails_to_parse() {
    let error = tampered_gateway(|report| {
        let keyset = report["attestation"]["workload_keyset"]
            .as_object_mut()
            .unwrap();
        keyset.remove("receipt_signing_keys");
    })
    .await;
    malformed_result(Err::<(), _>(error));
}

#[tokio::test]
async fn a_signed_receipt_without_served_at_fails_to_parse() {
    let result = resigned_receipt(|receipt| {
        receipt.as_object_mut().unwrap().remove("served_at");
    })
    .await;
    malformed_result(result);
}

#[tokio::test]
async fn a_cached_session_needs_a_fresh_allow_list_answer() {
    let allow_list = OnChain::allowing();
    let mut verified = glm_session_with(&glm_run(&allow_list, GLM_SERVED_AT, GLM_SERVED_AT))
        .await
        .unwrap();
    let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT);
    let stale = GLM_SERVED_AT + ALLOW_LIST_TTL;
    verified.covers(&receipt, stale - 1).unwrap();
    assert_eq!(
        verified.covers(&receipt, stale),
        Err(CoverageError::StaleAllowList)
    );

    let refused = OnChain::answering(Ok(false));
    rejected_with(
        verified.refresh_allow_list(&refused, stale).await,
        "app 76e3ab15bbe919d7e3080b5fdcb71dcaeac23926 does not allow",
    );
    assert_eq!(
        verified.covers(&receipt, stale),
        Err(CoverageError::StaleAllowList)
    );
    let unreachable = OnChain::answering(Err("connection refused"));
    unavailable_with(
        verified.refresh_allow_list(&unreachable, stale).await,
        "compose allow-list lookup for app",
    );
    assert_eq!(
        verified.covers(&receipt, stale),
        Err(CoverageError::StaleAllowList)
    );

    let refreshed = OnChain::allowing();
    verified
        .refresh_allow_list(&refreshed, stale)
        .await
        .unwrap();
    verified.covers(&receipt, stale).unwrap();
    verified
        .covers(&receipt, stale + ALLOW_LIST_TTL - 1)
        .unwrap();
    assert_eq!(
        verified.covers(&receipt, stale + ALLOW_LIST_TTL),
        Err(CoverageError::StaleAllowList)
    );
    let expected = ComposeQuery {
        chain: Chain::Ethereum,
        app_id: bytes(glm().apps[0].id),
        compose_hash: bytes("e3197fa1ca243102abea20c040e2e8260b14cecb94558f5d26c29d620361bd3f"),
    };
    assert_eq!(refreshed.queries(), [expected]);
}

#[tokio::test]
async fn a_signing_address_other_than_the_quoted_one_fails_closed() {
    let result = glm_session(|_, evidence| {
        attestation(evidence)["signing_address"] = Value::from(format!("0x{}", "22".repeat(20)));
    })
    .await;
    assert_eq!(result, Err(rejected("session report_data")));
}

#[test]
fn a_compose_without_lora_paths_fails_closed() {
    let lora = "      --lora-paths, \"unc=/hub/models--PhalaCloud--GLM-5.3-NVFP4-Uncensored-LoRA/snapshots/\
                3b7a044bf47f4dc3f0d6488a959580a5830a28ec\",\n";
    rejected_with(
        glm_weights_after(lora, ""),
        "no --lora-paths for PhalaCloud/GLM-5.3-NVFP4-Uncensored-LoRA",
    );
}

#[tokio::test]
async fn re_verification_reuses_a_fresh_allow_list_answer_for_the_same_compose() {
    let first_lookup = OnChain::allowing();
    let first = glm_session_with(&glm_run(&first_lookup, GLM_SERVED_AT, GLM_SERVED_AT))
        .await
        .unwrap();
    let unreachable = OnChain::answering(Err("connection refused"));
    let later = GLM_SERVED_AT + 10;
    let reused = glm_session_with(&SessionRun {
        cached: Some(&first),
        ..glm_run(&unreachable, GLM_SERVED_AT, later)
    })
    .await
    .unwrap();
    assert_eq!(unreachable.queries(), []);
    let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT);
    assert_eq!(
        reused.covers(&receipt, GLM_SERVED_AT + ALLOW_LIST_TTL),
        Err(CoverageError::StaleAllowList)
    );

    let mut other_compose = first.clone();
    other_compose.compose_hash = [0; 32];
    let other_session = glm_session(|record, _| record["expires_at"] = value!(GLM_EXPIRES - 1))
        .await
        .unwrap();
    let stale = GLM_SERVED_AT + ALLOW_LIST_TTL;
    for (cached, now) in [
        (&first, stale),
        (&other_compose, later),
        (&other_session, later),
    ] {
        let unreachable = OnChain::answering(Err("connection refused"));
        let result = glm_session_with(&SessionRun {
            cached: Some(cached),
            ..glm_run(&unreachable, GLM_SERVED_AT, now)
        })
        .await;
        unavailable_with(result, "compose allow-list lookup for app");
        assert_eq!(unreachable.queries().len(), 1);
    }
}

/// The gateway attested at `now`, also listing the test receipt key.
async fn caller_gateway(now: u64, allow_list: &OnChain, key: &SigningKey) -> VerifiedGateway {
    let report = GatewayReport::parse(&fixture("gateway-attestation.json")).unwrap();
    let quote = &json("gateway-attestation.json")["attestation"]["evidence"]["quote"];
    assert_eq!(report.quote_hex(), quote.as_str().unwrap());
    let mut gateway = report
        .verify(inputs(&nonce(), now), allow_list)
        .await
        .unwrap();
    gateway.receipt_keys.push(key.verifying_key());
    gateway.check_request(&live_spki(), now).unwrap();
    gateway
}

/// A GLM receipt for a request sent at `sent_at` and served at `served_at`.
fn caller_receipt(
    key: &SigningKey,
    gateway: &VerifiedGateway,
    sent_at: u64,
    served_at: u64,
) -> Result<VerifiedReceipt, PhalaError> {
    let bytes = signed_glm_receipt(key, |receipt| receipt["served_at"] = value!(served_at));
    verify_receipt(&bytes, gateway, &glm_expectation(sent_at, served_at))
}

/// Fetch the session `receipt` names, collateral for its quote and NVIDIA's
/// verdict expiring at `gpus_expire`, and verify it.
async fn caller_session(
    receipt: &VerifiedReceipt,
    now: u64,
    gpus_expire: u64,
    allow_list: &OnChain,
    cached: Option<&VerifiedSession>,
) -> Result<VerifiedSession, PhalaError> {
    let session = Session::parse(&fixture("glm-session.json"), receipt)?;
    let mut evidence = decoded_evidence(&json("glm-session.json"));
    assert_eq!(session.quote_hex(), attestation(&mut evidence)["quote"]);
    let request = session.nras_request()?;
    let signer = Signer::new();
    let nonce = request["nonce"].as_str().unwrap();
    let response = signer.response_with(nonce, 4, |claims| claims["exp"] = value!(gpus_expire));
    let inputs = SessionInputs {
        receipt,
        collateral: collateral("glm"),
        nras_response: &response,
        jwks: &signer.jwks,
        now,
        cached,
    };
    session.verify(inputs, allow_list).await
}

#[tokio::test]
async fn a_caller_reuses_a_cached_session_and_acts_on_each_coverage_error() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let allow_list = OnChain::allowing();
    let start = GLM_ESTABLISHED + 100;
    let gpus_expire = start + 600;

    let gateway = caller_gateway(start, &allow_list, &key).await;
    let first = caller_receipt(&key, &gateway, start, start).unwrap();
    assert_eq!(first.session_id(), glm_session_id());
    let mut session = caller_session(&first, start, gpus_expire, &allow_list, None)
        .await
        .unwrap();
    assert_eq!(allow_list.queries().len(), 2);

    let second = caller_receipt(&key, &gateway, start + 30, start + 30).unwrap();
    session.covers(&second, start + 30).unwrap();
    assert_eq!(allow_list.queries().len(), 2);

    let later = start + ALLOW_LIST_TTL + 100;
    rejected_with(
        caller_receipt(&key, &gateway, later, later),
        "request sent outside the gateway result's validity",
    );
    let gateway = caller_gateway(later, &allow_list, &key).await;
    let third = caller_receipt(&key, &gateway, later, later).unwrap();
    assert_eq!(
        session.covers(&third, later),
        Err(CoverageError::StaleAllowList)
    );
    session
        .refresh_allow_list(&allow_list, later)
        .await
        .unwrap();
    session.covers(&third, later).unwrap();
    assert_eq!(allow_list.queries().len(), 4);

    let lapsed = gpus_expire + 10;
    let fourth = caller_receipt(&key, &gateway, lapsed, lapsed).unwrap();
    assert_eq!(
        session.covers(&fourth, lapsed),
        Err(CoverageError::Reverify("session appraisal expired"))
    );
    let renewed = caller_session(&fourth, lapsed, lapsed + 600, &allow_list, Some(&session))
        .await
        .unwrap();
    renewed.covers(&fourth, lapsed).unwrap();
    assert_eq!(allow_list.queries().len(), 4);

    let gateway = caller_gateway(GLM_EXPIRES, &allow_list, &key).await;
    let past_window = caller_receipt(&key, &gateway, GLM_EXPIRES, GLM_EXPIRES).unwrap();
    assert_eq!(
        renewed.covers(&past_window, GLM_EXPIRES),
        Err(CoverageError::Reverify(
            "receipt served outside the session window"
        ))
    );
    let reverified = caller_session(
        &past_window,
        GLM_EXPIRES,
        GLM_EXPIRES + 600,
        &allow_list,
        Some(&renewed),
    )
    .await;
    rejected_with(reverified, "receipt served outside the session window");

    let other_session = signed_glm_receipt(&key, |receipt| {
        receipt["served_at"] = value!(GLM_EXPIRES);
        receipt["event_log"][4]["session_id"] = value!("0".repeat(64));
    });
    let expected = glm_expectation(GLM_EXPIRES, GLM_EXPIRES);
    let other = verify_receipt(&other_session, &gateway, &expected).unwrap();
    assert_eq!(
        renewed.covers(&other, GLM_EXPIRES),
        Err(CoverageError::Reject(
            "receipt names another session or model"
        ))
    );
    rejected_with(
        Session::parse(&fixture("glm-session.json"), &other).map(|_| ()),
        "session record does not hash to its id",
    );
    let mut forged = serde_json::from_slice::<Value>(&other_session).unwrap();
    forged["served_at"] = value!(GLM_EXPIRES - 1);
    rejected_with(
        verify_receipt(&serde_json::to_vec(&forged).unwrap(), &gateway, &expected),
        "receipt signature",
    );
}

#[tokio::test]
async fn an_allow_list_answer_from_the_future_is_stale() {
    let allow_list = OnChain::allowing();
    let verified = glm_session_with(&glm_run(&allow_list, GLM_SERVED_AT, GLM_SERVED_AT))
        .await
        .unwrap();
    let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT);
    assert_eq!(
        verified.covers(&receipt, GLM_SERVED_AT - 1),
        Err(CoverageError::StaleAllowList)
    );
}

#[tokio::test]
async fn a_cached_answer_for_another_target_is_not_reused() {
    let allow_list = OnChain::allowing();
    let mut cached = glm_session_with(&glm_run(&allow_list, GLM_SERVED_AT, GLM_SERVED_AT))
        .await
        .unwrap();
    cached.set_target(target("phala/qwen4-35b-a3b-uncensored").unwrap());
    let unreachable = OnChain::answering(Err("connection refused"));
    let result = glm_session_with(&SessionRun {
        cached: Some(&cached),
        ..glm_run(&unreachable, GLM_SERVED_AT, GLM_SERVED_AT + 10)
    })
    .await;
    unavailable_with(result, "compose allow-list lookup for app");
    assert_eq!(unreachable.queries().len(), 1);
}

#[tokio::test]
async fn a_cached_answer_for_another_app_is_not_reused() {
    let allow_list = OnChain::allowing();
    let mut cached = glm_session_with(&glm_run(&allow_list, GLM_SERVED_AT, GLM_SERVED_AT))
        .await
        .unwrap();
    cached.set_app(&target("phala/qwen4-35b-a3b-uncensored").unwrap().apps[0]);
    let unreachable = OnChain::answering(Err("connection refused"));
    let result = glm_session_with(&SessionRun {
        cached: Some(&cached),
        ..glm_run(&unreachable, GLM_SERVED_AT, GLM_SERVED_AT + 10)
    })
    .await;
    unavailable_with(result, "compose allow-list lookup for app");
    assert_eq!(unreachable.queries().len(), 1);
}

#[tokio::test]
async fn a_session_verified_for_another_sessions_receipt_fails_closed() {
    let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT);
    let session = Session::parse(&fixture("glm-session.json"), &receipt).unwrap();
    let request = session.nras_request().unwrap();
    let signer = Signer::new();
    let response = signer.response(request["nonce"].as_str().unwrap(), 4);
    let other = glm_receipt_for(&"0".repeat(64), GLM_SERVED_AT);
    let inputs = SessionInputs {
        receipt: &other,
        collateral: collateral("glm"),
        nras_response: &response,
        jwks: &signer.jwks,
        now: GLM_SERVED_AT,
        cached: None,
    };
    let allow_list = OnChain::allowing();
    rejected_with(
        session.verify(inputs, &allow_list).await,
        "receipt names another session or model",
    );
    assert_eq!(allow_list.queries(), []);
}

#[test]
fn a_gateway_keyset_with_a_fractional_number_fails_closed() {
    let mut report = json("gateway-attestation.json");
    report["attestation"]["workload_keyset"]["weight"] = value!(1.5);
    let bytes = serde_json::to_vec(&report).unwrap();
    malformed_result(GatewayReport::parse(&bytes).map(|_| ()));
}

#[tokio::test]
async fn a_receipt_with_a_fractional_number_fails_closed() {
    let mut receipt = json("glm-receipt.json");
    receipt["weight"] = value!(1.5);
    let result = verify_receipt(
        &serde_json::to_vec(&receipt).unwrap(),
        &gateway_at(GLM_SERVED_AT).await,
        &glm_expectation(GLM_SERVED_AT, GLM_SERVED_AT),
    );
    malformed_result(result);
}

#[test]
fn a_session_integer_beyond_javascripts_range_fails_closed() {
    let mut record = json("glm-session.json");
    record["established_at"] = value!(1_u64 << 53);
    let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT);
    let bytes = serde_json::to_vec(&record).unwrap();
    malformed_result(Session::parse(&bytes, &receipt).map(|_| ()));
}

#[test]
fn an_nvidia_payload_that_is_not_json_fails_closed() {
    let (bytes, id) = resealed(|_, evidence| {
        attestation(evidence)["nvidia_payload"] = value!("not json");
    });
    let receipt = glm_receipt_for(&id, GLM_SERVED_AT);
    malformed_result(Session::parse(&bytes, &receipt).map(|_| ()));
}

#[tokio::test]
async fn a_binding_value_of_the_wrong_length_fails_closed() {
    malformed_result(
        glm_session(|_, evidence| {
            attestation(evidence)["signing_address"] = value!("11".repeat(19));
        })
        .await,
    );
    malformed_result(
        glm_session(|_, evidence| {
            attestation(evidence)["tls_cert_fingerprint"] = value!("11".repeat(31));
        })
        .await,
    );
    malformed_result(
        glm_session(|record, _| {
            record["channel_binding"][0]["spki_sha256"] = value!("11".repeat(31));
        })
        .await,
    );
}

#[tokio::test]
async fn a_refresh_asks_the_contract_only_once_the_answer_is_stale() {
    let allow_list = OnChain::allowing();
    let mut verified = glm_session_with(&glm_run(&allow_list, GLM_SERVED_AT, GLM_SERVED_AT))
        .await
        .unwrap();
    let refresh = OnChain::allowing();
    let stale = GLM_SERVED_AT + ALLOW_LIST_TTL;
    verified
        .refresh_allow_list(&refresh, stale - 1)
        .await
        .unwrap();
    assert_eq!(refresh.queries(), []);
    verified.refresh_allow_list(&refresh, stale).await.unwrap();
    verified
        .refresh_allow_list(&refresh, stale + 1)
        .await
        .unwrap();
    assert_eq!(refresh.queries().len(), 1);
}

#[tokio::test]
async fn a_gateway_event_log_that_is_not_json_fails_closed() {
    let mut report = json("gateway-attestation.json");
    report["attestation"]["evidence"]["event_log"] = value!("not json");
    malformed_result(GatewayReport::parse(&serde_json::to_vec(&report).unwrap()).map(|_| ()));
}

#[test]
fn a_session_without_established_at_fails_closed() {
    let mut record = json("glm-session.json");
    record.as_object_mut().unwrap().remove("established_at");
    let canonical = jcs::canonical(&record).unwrap();
    let receipt = glm_receipt_for(&hex::encode(sha256(canonical.as_bytes())), GLM_SERVED_AT);
    malformed_result(Session::parse(canonical.as_bytes(), &receipt).map(|_| ()));
}

#[test]
fn an_app_compose_that_is_not_json_fails_closed() {
    malformed_result(weights_of("not json", glm()));
}

#[tokio::test]
async fn a_session_refreshes_its_allow_list_on_the_app_it_measured() {
    for (name, app) in [
        ("qwen-12af0aa4", "12af0aa4f9c0a4ec8564cdbca7479cbf04c5ea97"),
        ("qwen-bb3828dd", "bb3828ddb275bc5f05802b9b5f9a881539f441c1"),
    ] {
        let headers = String::from_utf8(fixture(&format!("{name}-response-headers.txt"))).unwrap();
        let now = response_time(&headers);
        let receipt_json = json(&format!("{name}-receipt.json"));
        let model = receipt_json["model"].as_str().unwrap();
        let sent_at = receipt_json["served_at"].as_u64().unwrap();
        let receipt = verify_receipt(
            &fixture(&format!("{name}-receipt.json")),
            &gateway_at(sent_at).await,
            &expectation(name, model, sent_at, now),
        )
        .unwrap();
        let allow_list = OnChain::allowing();
        let run = SessionRun {
            receipt,
            now,
            gpus: 1,
            nras_nonce: None,
            gpus_expire: None,
            allow_list: &allow_list,
            cached: None,
        };
        let session = fixture(&format!("{name}-session.json"));
        let mut verified = verify_session(name, &session, &run).await.unwrap();
        let refreshed = OnChain::allowing();
        verified
            .refresh_allow_list(&refreshed, now + ALLOW_LIST_TTL)
            .await
            .unwrap();
        let asked: Vec<_> = refreshed
            .queries()
            .iter()
            .map(|query| query.app_id)
            .collect();
        assert_eq!(asked, [bytes(app)], "{name}");
    }
}
