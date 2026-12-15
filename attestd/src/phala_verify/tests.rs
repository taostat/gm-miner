#![expect(clippy::unwrap_used, reason = "fixture decoding fails the test")]

use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dcap_qvl::QuoteCollateralV3;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::*;
use crate::tee_evidence::nras::tests::Signer;

/// When the gateway report was fetched.
const GATEWAY_NOW: u64 = 1_797_340_276;
/// The SHA-256 of `api.redpill.ai`'s TLS SPKI at that time.
const LIVE_SPKI: &str = "08ef73dce9d18eeec450dc0e5dabe1a3da2b1d8f06be83e9f8329574fe507e59";
const GLM_SERVED_AT: u64 = 1_797_336_865;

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

fn live_spki() -> [u8; 32] {
    hex::decode(LIVE_SPKI).unwrap().try_into().unwrap()
}

fn nonce() -> [u8; 32] {
    hex::decode(fixture("gateway-nonce.txt"))
        .unwrap()
        .try_into()
        .unwrap()
}

fn verify_gateway_with(
    report: &[u8],
    nonce: &[u8; 32],
    spki: &[u8; 32],
) -> Result<VerifiedGateway, PhalaError> {
    verify_gateway(GatewayEvidence {
        report,
        nonce,
        live_spki_sha256: spki,
        collateral: collateral("gateway"),
        now: GATEWAY_NOW,
    })
}

fn gateway() -> VerifiedGateway {
    verify_gateway_with(&fixture("gateway-attestation.json"), &nonce(), &live_spki()).unwrap()
}

fn tampered_gateway(edit: impl FnOnce(&mut Value)) -> PhalaError {
    let mut report = json("gateway-attestation.json");
    edit(&mut report);
    let bytes = serde_json::to_vec(&report).unwrap();
    verify_gateway_with(&bytes, &nonce(), &live_spki()).unwrap_err()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn expectation<'a>(name: &str, target: &'a Target, now: u64) -> ReceiptExpectation<'a> {
    ReceiptExpectation {
        target,
        request_sha256: sha256(&fixture(&format!("{name}-request.json"))),
        response_sha256: sha256(&fixture(&format!("{name}-response.json"))),
        now,
    }
}

fn glm() -> &'static Target {
    target("phala/glm-5.3-uncensored").unwrap()
}

fn glm_receipt(expected: &ReceiptExpectation<'_>) -> Result<VerifiedReceipt, PhalaError> {
    verify_receipt(&fixture("glm-receipt.json"), &gateway(), expected)
}

/// The session record with `edit` applied to it and its decoded evidence,
/// re-sealed: evidence digest and session id recomputed.
fn reseal(name: &str, edit: impl FnOnce(&mut Value, &mut Value)) -> (Vec<u8>, String) {
    let mut record = json(&format!("{name}-session.json"));
    let data = record["evidence"]["data"].as_str().unwrap();
    let encoded = data.strip_prefix("data:application/json;base64,").unwrap();
    let mut evidence: Value = serde_json::from_slice(&STANDARD.decode(encoded).unwrap()).unwrap();
    edit(&mut record, &mut evidence);
    let bytes = serde_json::to_vec(&evidence).unwrap();
    record["evidence"]["data"] = Value::String(format!(
        "data:application/json;base64,{}",
        STANDARD.encode(&bytes)
    ));
    record["evidence"]["digest"] = Value::String(format!("sha256:{}", hex::encode(sha256(&bytes))));
    let canonical = jcs::canonical(&record).unwrap();
    let id = hex::encode(sha256(canonical.as_bytes()));
    (canonical.into_bytes(), id)
}

struct SessionRun<'a> {
    target: &'a Target,
    served_at: u64,
    now: u64,
    gpus: usize,
}

fn verify_session(
    name: &str,
    bytes: &[u8],
    id: &str,
    run: &SessionRun<'_>,
) -> Result<VerifiedSession, PhalaError> {
    let session = Session::parse(bytes, id)?;
    let request = session.nras_request()?;
    let signer = Signer::new();
    let response = signer.response(request["nonce"].as_str().unwrap(), run.gpus);
    session.verify(SessionInputs {
        target: run.target,
        served_at: run.served_at,
        collateral: collateral(name),
        nras_response: &response,
        jwks: &signer.jwks,
        now: run.now,
    })
}

fn glm_run(served_at: u64, now: u64) -> SessionRun<'static> {
    SessionRun {
        target: glm(),
        served_at,
        now,
        gpus: 4,
    }
}

fn glm_session(edit: impl FnOnce(&mut Value, &mut Value)) -> Result<VerifiedSession, PhalaError> {
    let (bytes, id) = reseal("glm", edit);
    verify_session("glm", &bytes, &id, &glm_run(GLM_SERVED_AT, GLM_SERVED_AT))
}

#[test]
fn the_gateway_report_attests_its_keyset_for_our_nonce() {
    let verified = gateway();
    assert_eq!(
        verified.keyset_digest(),
        "sha256:d9abe2187d6258e4a3e45bbcf3a39684bf015c5ca45af92d0f4a6452739eb14f"
    );
    assert_eq!(
        hex::encode(verified.receipt_key.as_bytes()),
        "c9bd1a9c235cfffbd07d71fb5d9ea5f51d50fe1edb937f1189ab0e771722f34e"
    );
    assert!(verified.expires_at() > GATEWAY_NOW);
}

#[test]
fn every_target_verifies_end_to_end_from_its_capture() {
    for (name, gpus) in [("glm", 4), ("qwen", 1), ("gemma", 1), ("deepseek", 2)] {
        let receipt_json = json(&format!("{name}-receipt.json"));
        let target = target(receipt_json["model"].as_str().unwrap()).unwrap();
        let served_at = receipt_json["served_at"].as_u64().unwrap();
        let receipt = verify_receipt(
            &fixture(&format!("{name}-receipt.json")),
            &gateway(),
            &expectation(name, target, served_at),
        )
        .unwrap();
        let session = fixture(&format!("{name}-session.json"));
        let run = SessionRun {
            target,
            served_at,
            now: served_at,
            gpus,
        };
        let verified = verify_session(name, &session, &receipt.session_id, &run).unwrap();
        assert!(verified.expires_at > served_at, "{name}");
    }
}

#[test]
fn every_target_has_one_capture() {
    let captured = ["glm", "qwen", "gemma", "deepseek"]
        .map(|name| json(&format!("{name}-receipt.json"))["model"].clone());
    let models = TARGETS.map(|target| Value::from(target.model));
    assert_eq!(captured, models);
}

#[test]
fn another_nonce_fails_the_gateway_binding() {
    let error = verify_gateway_with(&fixture("gateway-attestation.json"), &[0; 32], &live_spki())
        .unwrap_err();
    assert_eq!(error, PhalaError::ReportData("attestation.report_data"));
}

#[test]
fn a_flipped_report_data_byte_fails_closed() {
    let error = tampered_gateway(|report| {
        let served = report["attestation"]["evidence"]["quote_report_data"]
            .as_str()
            .unwrap();
        let flipped = format!("{}ff", &served[..126]);
        report["attestation"]["evidence"]["quote_report_data"] = Value::String(flipped);
    });
    assert_eq!(error, PhalaError::ReportData("evidence.quote_report_data"));
}

#[test]
fn a_keyset_other_than_the_attested_one_fails_closed() {
    let error = tampered_gateway(|report| {
        report["attestation"]["workload_keyset"]["not_after"] = Value::from(1);
    });
    assert_eq!(error, PhalaError::KeysetDigest);
}

#[test]
fn a_tampered_kms_chain_signature_fails_closed() {
    let error = tampered_gateway(|report| {
        let link =
            &mut report["attestation"]["evidence"]["key_custody"]["keys"][0]["signature_chain"][0];
        let flipped = format!("00{}", &link.as_str().unwrap()[2..]);
        *link = Value::String(flipped);
    });
    assert_eq!(error, PhalaError::KmsChain("receipt".to_owned()));
}

#[test]
fn a_custody_key_issued_for_another_purpose_fails_closed() {
    // The chain still recovers, to keys the KMS root never issued.
    let error = tampered_gateway(|report| {
        report["attestation"]["evidence"]["key_custody"]["keys"][0]["purpose"] =
            Value::from("aci.e2ee.v1");
    });
    assert_eq!(error, PhalaError::KmsChain("receipt".to_owned()));
}

#[test]
fn a_gateway_rtmr3_payload_edit_fails_closed() {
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
    });
    assert_eq!(error, PhalaError::EventDigest("instance-id".to_owned()));
}

#[test]
fn a_tls_spki_other_than_the_connections_fails_closed() {
    let error =
        verify_gateway_with(&fixture("gateway-attestation.json"), &nonce(), &[7; 32]).unwrap_err();
    assert_eq!(
        error,
        PhalaError::TlsSpki("downstream binding is not the connection's key")
    );
}

#[test]
fn an_expired_keyset_fails_closed() {
    let error = verify_gateway(GatewayEvidence {
        report: &fixture("gateway-attestation.json"),
        nonce: &nonce(),
        live_spki_sha256: &live_spki(),
        collateral: collateral("gateway"),
        now: 1_799_306_181,
    })
    .unwrap_err();
    assert_eq!(error, PhalaError::KeysetExpired);
}

#[test]
fn a_flipped_receipt_signature_byte_fails_closed() {
    let mut receipt = json("glm-receipt.json");
    let signature = receipt["signature"].as_str().unwrap();
    receipt["signature"] = Value::String(format!("{}00", &signature[..126]));
    let error = verify_receipt(
        &serde_json::to_vec(&receipt).unwrap(),
        &gateway(),
        &expectation("glm", glm(), GLM_SERVED_AT),
    )
    .unwrap_err();
    assert_eq!(error, PhalaError::ReceiptSignature);
}

#[test]
fn a_tampered_signed_receipt_field_fails_the_signature() {
    let mut receipt = json("glm-receipt.json");
    receipt["event_log"][4]["model_id"] = Value::from("z-ai/glm-5.3");
    let error = verify_receipt(
        &serde_json::to_vec(&receipt).unwrap(),
        &gateway(),
        &expectation("glm", glm(), GLM_SERVED_AT),
    )
    .unwrap_err();
    assert_eq!(error, PhalaError::ReceiptSignature);
}

#[test]
fn a_response_body_other_than_the_receipted_one_fails_closed() {
    let mut expected = expectation("glm", glm(), GLM_SERVED_AT);
    expected.response_sha256 = sha256(b"{}");
    assert_eq!(
        glm_receipt(&expected).unwrap_err(),
        PhalaError::BodyHash("response.returned")
    );
    let mut expected = expectation("glm", glm(), GLM_SERVED_AT);
    expected.request_sha256 = sha256(b"{}");
    assert_eq!(
        glm_receipt(&expected).unwrap_err(),
        PhalaError::BodyHash("request.received")
    );
}

#[test]
fn an_upstream_model_other_than_the_targets_fails_closed() {
    let other = Target {
        canonical_model_id: "z-ai/glm-5.3",
        ..TARGETS[0]
    };
    let error = glm_receipt(&expectation("glm", &other, GLM_SERVED_AT)).unwrap_err();
    assert_eq!(error, PhalaError::ModelId("z-ai/glm-5.3:unc".to_owned()));
}

#[test]
fn a_receipt_for_another_model_fails_closed() {
    let other = &TARGETS[1];
    let error = glm_receipt(&expectation("glm", other, GLM_SERVED_AT)).unwrap_err();
    assert_eq!(error, PhalaError::ReceiptField("model"));
}

#[test]
fn a_receipt_served_outside_the_skew_fails_closed() {
    let late = GLM_SERVED_AT + receipt::SERVED_AT_SKEW + 1;
    let error = glm_receipt(&expectation("glm", glm(), late)).unwrap_err();
    assert_eq!(error, PhalaError::ServedAt);
}

#[test]
fn a_session_other_than_the_receipted_one_fails_closed() {
    let error = Session::parse(&fixture("glm-session.json"), &"0".repeat(64))
        .err()
        .unwrap();
    assert_eq!(error, PhalaError::SessionId);
}

#[test]
fn another_verifier_fails_closed() {
    let error = glm_session(|record, _| {
        record["verifier_id"] = Value::from("private-ai-verifier/tinfoil/v1");
    })
    .unwrap_err();
    assert_eq!(
        error,
        PhalaError::VerifierId("private-ai-verifier/tinfoil/v1".to_owned())
    );
}

#[test]
fn evidence_bytes_other_than_the_digested_ones_fail_closed() {
    let mut record = json("glm-session.json");
    record["evidence"]["digest"] = Value::from(format!("sha256:{}", "0".repeat(64)));
    let canonical = jcs::canonical(&record).unwrap();
    let id = hex::encode(sha256(canonical.as_bytes()));
    let error = Session::parse(canonical.as_bytes(), &id).err().unwrap();
    assert_eq!(error, PhalaError::EvidenceDigest);
}

#[test]
fn a_compose_off_the_allow_list_fails_closed() {
    let unreviewed = Target {
        compose_hashes: &[],
        ..TARGETS[0]
    };
    let run = SessionRun {
        target: &unreviewed,
        ..glm_run(GLM_SERVED_AT, GLM_SERVED_AT)
    };
    let error = verify_session(
        "glm",
        &fixture("glm-session.json"),
        &session_id("glm"),
        &run,
    )
    .unwrap_err();
    assert_eq!(
        error,
        PhalaError::ComposeNotAllowed(TARGETS[0].compose_hashes[0].to_owned())
    );
}

fn session_id(name: &str) -> String {
    hex::encode(sha256(&fixture(&format!("{name}-session.json"))))
}

fn attestation(evidence: &mut Value) -> &mut Value {
    &mut evidence["all_attestations"][0]
}

#[test]
fn a_request_nonce_other_than_the_quoted_one_fails_closed() {
    let other = "11".repeat(32);
    let error = glm_session(|_, evidence| {
        let attestation = attestation(evidence);
        attestation["request_nonce"] = Value::from(other.clone());
        let mut payload: Value =
            serde_json::from_str(attestation["nvidia_payload"].as_str().unwrap()).unwrap();
        payload["nonce"] = Value::from(other);
        attestation["nvidia_payload"] = Value::from(payload.to_string());
    })
    .unwrap_err();
    assert_eq!(error, PhalaError::ReportData("session quote"));
}

#[test]
fn gpu_evidence_for_another_nonce_fails_closed() {
    let error = glm_session(|_, evidence| {
        let attestation = attestation(evidence);
        let mut payload: Value =
            serde_json::from_str(attestation["nvidia_payload"].as_str().unwrap()).unwrap();
        payload["nonce"] = Value::from("22".repeat(32));
        attestation["nvidia_payload"] = Value::from(payload.to_string());
    })
    .unwrap_err();
    assert_eq!(error, PhalaError::GpuNonce);
}

#[test]
fn an_nras_verdict_for_another_nonce_fails_closed() {
    let session = Session::parse(&fixture("glm-session.json"), &session_id("glm")).unwrap();
    let signer = Signer::new();
    let error = session
        .verify(SessionInputs {
            target: glm(),
            served_at: GLM_SERVED_AT,
            collateral: collateral("glm"),
            nras_response: &signer.response(&"33".repeat(32), 4),
            jwks: &signer.jwks,
            now: GLM_SERVED_AT,
        })
        .unwrap_err();
    assert_same_variant(&error, &PhalaError::Nras(String::new()));
}

fn assert_same_variant(error: &PhalaError, expected: &PhalaError) {
    assert_eq!(
        std::mem::discriminant(error),
        std::mem::discriminant(expected),
        "{error}"
    );
}

#[test]
fn a_session_rtmr3_payload_edit_fails_closed() {
    let error = glm_session(|_, evidence| {
        let events = &mut attestation(evidence)["info"]["tcb_info"]["event_log"];
        let instance = events
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|event| event["event"] == "instance-id")
            .unwrap();
        instance["event_payload"] = Value::from("00");
    })
    .unwrap_err();
    assert_eq!(error, PhalaError::EventDigest("instance-id".to_owned()));
}

#[test]
fn a_channel_binding_other_than_the_attested_key_fails_closed() {
    let error = glm_session(|record, _| {
        record["channel_binding"][0]["spki_sha256"] = Value::from("44".repeat(32));
    })
    .unwrap_err();
    assert_eq!(error, PhalaError::ChannelBinding);
}

#[test]
fn an_nras_verdict_for_fewer_gpus_fails_closed() {
    let run = SessionRun {
        gpus: 3,
        ..glm_run(GLM_SERVED_AT, GLM_SERVED_AT)
    };
    let error = glm_session_with(&run).unwrap_err();
    assert_same_variant(&error, &PhalaError::Nras(String::new()));
}

#[test]
fn gpu_evidence_short_of_the_hardware_class_fails_closed() {
    let error = glm_session(|_, evidence| {
        let attestation = attestation(evidence);
        let mut payload: Value =
            serde_json::from_str(attestation["nvidia_payload"].as_str().unwrap()).unwrap();
        payload["evidence_list"].as_array_mut().unwrap().pop();
        attestation["nvidia_payload"] = Value::from(payload.to_string());
    })
    .unwrap_err();
    assert_same_variant(&error, &PhalaError::GpuEvidence(String::new()));
}

fn glm_session_with(run: &SessionRun<'_>) -> Result<VerifiedSession, PhalaError> {
    verify_session("glm", &fixture("glm-session.json"), &session_id("glm"), run)
}

#[test]
fn an_expired_session_fails_closed() {
    let established = 1_797_333_470;
    let run = glm_run(GLM_SERVED_AT, established + session::MAX_SESSION_AGE + 1);
    assert_eq!(
        glm_session_with(&run).unwrap_err(),
        PhalaError::SessionStale
    );
}

#[test]
fn a_receipt_served_outside_the_session_window_fails_closed() {
    let expires = 1_797_337_070;
    let run = glm_run(expires + 1, GLM_SERVED_AT);
    assert_eq!(
        glm_session_with(&run).unwrap_err(),
        PhalaError::SessionWindow
    );
    let run = glm_run(1_797_333_469, GLM_SERVED_AT);
    assert_eq!(
        glm_session_with(&run).unwrap_err(),
        PhalaError::SessionWindow
    );
}

#[test]
fn the_session_freshness_bound_caps_its_cache_lifetime() {
    let verified = glm_session_with(&glm_run(GLM_SERVED_AT, GLM_SERVED_AT)).unwrap();
    assert_eq!(verified.expires_at, 1_797_337_070);
}
