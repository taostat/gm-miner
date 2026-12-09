#![expect(
    clippy::expect_used,
    reason = "wiremock test setup fails hard when its local fixture cannot be created"
)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use wiremock::{matchers::any, Mock, MockServer, Request, Respond, ResponseTemplate};

use super::{
    classify_verification_error, BedrockCredentials, BedrockVerifier, Endpoints,
    VerificationFailureKind,
};

const REGION: &str = "us-east-2";
const SELECTOR: &str = "global.amazon.ergo-1.0";

#[derive(Clone)]
struct Fixture {
    account_id: String,
    overrides: HashMap<String, ResponseTemplate>,
}

struct FixtureResponder(Arc<Mutex<Fixture>>);

impl Respond for FixtureResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let fixture = self.0.lock().expect("fixture lock").clone();
        let path = request.url.path();
        let route_key = if request.headers.contains_key("x-amz-target") {
            format!("{} {path} organizations", request.method)
        } else {
            format!("{} {path}", request.method)
        };
        let query_key = request
            .url
            .query()
            .map_or_else(|| route_key.clone(), |query| format!("{route_key}?{query}"));
        if let Some(response) = fixture
            .overrides
            .get(&query_key)
            .or_else(|| fixture.overrides.get(&route_key))
        {
            return response.clone();
        }
        match route_key.as_str() {
            "POST /" if request.body == b"Action=GetCallerIdentity&Version=2011-06-15" => {
                ResponseTemplate::new(200).set_body_raw(
                    format!(
                        "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>{}</Account><Arn>arn:aws:iam::{}:user/gm-miner</Arn><UserId>AIDAEXAMPLE</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>",
                        fixture.account_id, fixture.account_id
                    ),
                    "application/xml",
                )
            }
            "GET /logging/modelinvocations" => json_response(200, json!({"loggingConfig": {}})),
            "GET /data-retention" => json_response(200, json!({"mode":"none"})),
            "GET /v1/data_retention/storage/anthropic"
            | "GET /v1/data_retention/storage/openai" => json_response(
                404,
                json!({"__type":"ResourceNotFoundException","message":"not configured"}),
            ),
            "GET /trusted-access-programs" => json_response(
                200,
                json!({"programSummaries":[{"programId":"program-a","status":"requestable"}]}),
            ),
            "GET /projects" => json_response(
                200,
                json!({"projectSummaries":[{"id":"default"}]}),
            ),
            "GET /projects/default" => json_response(
                200,
                json!({"id":"default","dataRetention":{"mode":"inherit"}}),
            ),
            "GET /enforcedGuardrailsConfiguration" => {
                json_response(200, json!({"guardrailsConfig":[]}))
            }
            "POST / organizations"
                if request.body == br#"{"PolicyType":"BEDROCK_POLICY","TargetId":"123456789012"}"# => json_response(
                400,
                json!({"__type":"EffectivePolicyNotFoundException","message":"not found"}),
            ),
            "GET /inference-profiles/global.amazon.ergo-1.0" => json_response(
                200,
                json!({"inferenceProfileId":SELECTOR,"type":"SYSTEM_DEFINED","status":"ACTIVE"}),
            ),
            "POST /openai/v1/chat/completions" => {
                json_response(200, json!({"model":"us.amazon.ergo-1.0"}))
            }
            _ => json_response(500, json!({"message":"unhandled test route"})),
        }
    }
}

fn json_response(status: u16, body: Value) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(body)
}

async fn verifier_with_fixture(
    timeout: Duration,
) -> (BedrockVerifier, Arc<Mutex<Fixture>>, MockServer) {
    let server = MockServer::start().await;
    let fixture = Arc::new(Mutex::new(Fixture {
        account_id: "123456789012".to_owned(),
        overrides: HashMap::new(),
    }));
    Mock::given(any())
        .respond_with(FixtureResponder(Arc::clone(&fixture)))
        .mount(&server)
        .await;
    let client = Client::builder()
        .timeout(timeout)
        .build()
        .expect("test HTTP client");
    let base = server.uri();
    let verifier = BedrockVerifier::with_client_and_endpoints(
        client,
        Endpoints {
            bedrock: Some(base.clone()),
            bedrock_runtime: Some(base.clone()),
            sts: Some(base.clone()),
            organizations: Some(base),
        },
    );
    (verifier, fixture, server)
}

fn credentials() -> BedrockCredentials {
    BedrockCredentials::new("AKIATEST", "test-secret")
}

fn selectors() -> Vec<String> {
    vec![SELECTOR.to_owned()]
}

async fn audit(verifier: &BedrockVerifier) -> super::BedrockAudit {
    verifier
        .audit_region(&credentials(), REGION, &selectors())
        .await
        .expect("valid test region and endpoints")
}

fn put_override(fixture: &Arc<Mutex<Fixture>>, key: &str, response: ResponseTemplate) {
    fixture
        .lock()
        .expect("fixture lock")
        .overrides
        .insert(key.to_owned(), response);
}

async fn audit_with_http_error(
    key: &str,
    status: u16,
    error_type: Option<&str>,
    body: &str,
) -> super::BedrockAudit {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    let mut response = ResponseTemplate::new(status).set_body_raw(body, "application/json");
    if let Some(error_type) = error_type {
        response = response.insert_header("x-amzn-errortype", error_type);
    }
    put_override(&fixture, key, response);
    audit(&verifier).await
}

fn assert_check_failure_kind(
    audit: &super::BedrockAudit,
    check: &str,
    expected: VerificationFailureKind,
) {
    let finding = audit.findings.iter().any(|finding| finding.check == check);
    let transient = audit
        .transient_errors
        .iter()
        .any(|error| error.check == check);
    assert_eq!(
        (finding, transient),
        match expected {
            VerificationFailureKind::Definitive => (true, false),
            VerificationFailureKind::Transient => (false, true),
        },
        "unexpected {check} classification: {:?}; {:?}",
        audit.findings,
        audit.transient_errors
    );
}

#[tokio::test]
async fn clean_account_passes_every_check() {
    let (verifier, _, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    let audit = audit(&verifier).await;
    assert!(
        audit.passed(),
        "findings: {:?}; transient: {:?}",
        audit.findings,
        audit.transient_errors
    );
    assert_eq!(audit.account_id.as_deref(), Some("123456789012"));
    assert_eq!(
        audit.principal_arn.as_deref(),
        Some("arn:aws:iam::123456789012:user/gm-miner")
    );
    assert!(audit.swept_completely);
}

#[tokio::test]
async fn chat_completion_probe_signs_the_documented_runtime_request() {
    let (verifier, _, server) = verifier_with_fixture(Duration::from_secs(5)).await;
    let echoed = verifier
        .chat_completion_model_echo(&credentials(), REGION, SELECTOR)
        .await
        .expect("the test model probe returns its raw model identifier");
    assert_eq!(echoed, "us.amazon.ergo-1.0");

    let requests = server.received_requests().await.expect("recorded requests");
    let probe = requests
        .iter()
        .find(|request| request.url.path() == "/openai/v1/chat/completions")
        .expect("the documented Chat Completions path was called");
    assert_eq!(probe.method.as_str(), "POST");
    let body: Value = serde_json::from_slice(&probe.body).expect("JSON request body");
    assert_eq!(
        body,
        json!({
            "model": SELECTOR,
            "messages": [{"role":"user","content":"Reply with OK."}],
            "max_completion_tokens": 1,
            "stream": false,
        })
    );
    let authorization = probe
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .expect("SigV4 authorization header");
    assert!(authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIATEST/"));
    assert!(authorization.contains("/us-east-2/bedrock/aws4_request"));
    assert_eq!(
        probe
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
}

#[tokio::test]
async fn chat_completion_probe_requires_a_model_echo() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "POST /openai/v1/chat/completions",
        json_response(200, json!({"id":"chatcmpl-example"})),
    );
    let error = verifier
        .chat_completion_model_echo(&credentials(), REGION, SELECTOR)
        .await
        .expect_err("a response without model identity is not a successful probe");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Transient
    );
}

#[tokio::test]
async fn every_check_rejects_its_dirty_state() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    assert!(
        audit(&verifier).await.passed(),
        "the baseline account must be clean before C0 is mutated"
    );
    {
        fixture.lock().expect("fixture lock").account_id = "210987654321".to_owned();
    }
    let first = audit(&verifier).await;
    assert!(first.findings.iter().any(|finding| finding.check == "C0"));

    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        json_response(200, json!({"loggingConfig":{"s3Config":{}}})),
    );
    put_override(
        &fixture,
        "GET /data-retention",
        json_response(200, json!({"mode":"default"})),
    );
    put_override(
        &fixture,
        "GET /v1/data_retention/storage/anthropic",
        json_response(200, json!({"storageDestination":"configured"})),
    );
    put_override(
        &fixture,
        "GET /trusted-access-programs",
        json_response(
            200,
            json!({"programSummaries":[{"programId":"program-a","status":"enabled"}]}),
        ),
    );
    put_override(
        &fixture,
        "GET /projects/default",
        json_response(
            200,
            json!({"id":"default","dataRetention":{"mode":"provider_data_share"}}),
        ),
    );
    put_override(
        &fixture,
        "GET /enforcedGuardrailsConfiguration",
        json_response(200, json!({"guardrailsConfig":[{"configId":"config-a"}]})),
    );
    put_override(
        &fixture,
        "POST / organizations",
        json_response(
            200,
            json!({"EffectivePolicy":{"PolicyType":"BEDROCK_POLICY"}}),
        ),
    );
    put_override(
        &fixture,
        "GET /inference-profiles/global.amazon.ergo-1.0",
        json_response(
            200,
            json!({"inferenceProfileId":SELECTOR,"type":"APPLICATION","status":"ACTIVE"}),
        ),
    );
    let audit = audit(&verifier).await;
    for check in ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8"] {
        assert!(
            audit.findings.iter().any(|finding| finding.check == check),
            "missing {check} finding: {:?}; transients: {:?}",
            audit.findings,
            audit.transient_errors
        );
    }
    assert!(audit.findings.len() >= 9);
}

#[tokio::test]
async fn unknown_logging_keys_and_policy_values_fail_closed() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        json_response(200, json!({"loggingConfig":{"futureSink":{}}})),
    );
    put_override(
        &fixture,
        "GET /data-retention",
        json_response(200, json!({"mode":"future-mode"})),
    );
    put_override(
        &fixture,
        "GET /trusted-access-programs",
        json_response(
            200,
            json!({"programSummaries":[{"programId":"program-a","status":"future-status"}]}),
        ),
    );
    let audit = audit(&verifier).await;
    assert!(audit.findings.iter().any(|finding| finding
        .message
        .contains("unknown invocation logging setting futureSink")));
    assert!(audit
        .findings
        .iter()
        .any(|finding| finding.message.contains("future-mode")));
    assert!(audit
        .findings
        .iter()
        .any(|finding| finding.message.contains("future-status")));
}

#[tokio::test]
async fn project_pagination_rejects_a_repeated_token_even_after_default_is_seen() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /projects",
        json_response(
            200,
            json!({"projectSummaries":[{"id":"default"}],"nextToken":"page-1"}),
        ),
    );
    let audit = audit(&verifier).await;
    assert!(audit
        .findings
        .iter()
        .any(|finding| finding.check == "C5"
            && finding.message.contains("pagination repeated a token")));
}

#[tokio::test]
async fn trusted_access_pagination_checks_a_distinct_final_page_and_escapes_tokens() {
    let (verifier, fixture, server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /trusted-access-programs",
        json_response(200, json!({"programSummaries":[],"nextToken":"cursor+/="})),
    );
    put_override(
        &fixture,
        "GET /trusted-access-programs?nextToken=cursor%2B%2F%3D",
        json_response(
            200,
            json!({"programSummaries":[{"programId":"program-b","status":"enabled"}]}),
        ),
    );

    let audit = audit(&verifier).await;
    assert!(audit.findings.iter().any(|finding| finding.check == "C4"));
    let requests = server.received_requests().await.expect("recorded requests");
    assert!(requests.iter().any(|request| {
        request.url.path() == "/trusted-access-programs"
            && request.url.query() == Some("nextToken=cursor%2B%2F%3D")
    }));
}

#[tokio::test]
async fn a_finding_survives_a_transient_on_the_next_trusted_access_page() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /trusted-access-programs",
        json_response(
            200,
            json!({
                "programSummaries":[{"programId":"program-a","status":"enabled"}],
                "nextToken":"next",
            }),
        ),
    );
    put_override(
        &fixture,
        "GET /trusted-access-programs?nextToken=next",
        json_response(503, json!({"message":"try later"})),
    );

    let audit = audit(&verifier).await;
    assert!(audit.findings.iter().any(|finding| finding.check == "C4"));
    assert!(audit
        .transient_errors
        .iter()
        .any(|error| error.check == "C4"));
}

#[tokio::test]
async fn default_project_can_be_found_on_a_distinct_final_page() {
    let (verifier, fixture, server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /projects",
        json_response(
            200,
            json!({"projectSummaries":[{"id":"other"}],"nextToken":"cursor+/="}),
        ),
    );
    put_override(
        &fixture,
        "GET /projects?nextToken=cursor%2B%2F%3D",
        json_response(200, json!({"projectSummaries":[{"id":"default"}]})),
    );

    let audit = audit(&verifier).await;
    assert!(!audit.findings.iter().any(|finding| finding.check == "C5"));
    let requests = server.received_requests().await.expect("recorded requests");
    assert!(requests.iter().any(|request| {
        request.url.path() == "/projects"
            && request.url.query() == Some("nextToken=cursor%2B%2F%3D")
    }));
    assert!(requests
        .iter()
        .any(|request| request.url.path() == "/projects/default"));
}

#[tokio::test]
async fn enforced_guardrail_pagination_checks_a_distinct_final_page() {
    let (verifier, fixture, server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /enforcedGuardrailsConfiguration",
        json_response(200, json!({"guardrailsConfig":[],"nextToken":"first"})),
    );
    put_override(
        &fixture,
        "GET /enforcedGuardrailsConfiguration?nextToken=first",
        json_response(
            200,
            json!({"guardrailsConfig":[{"configId":"guardrail-b"}]}),
        ),
    );

    let audit = audit(&verifier).await;
    assert!(audit.findings.iter().any(|finding| finding.check == "C6"));
    let requests = server.received_requests().await.expect("recorded requests");
    assert!(requests.iter().any(|request| {
        request.url.path() == "/enforcedGuardrailsConfiguration"
            && request.url.query() == Some("nextToken=first")
    }));
}

#[tokio::test]
async fn pagination_exhaustion_is_a_definitive_finding_for_c5() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /projects",
        json_response(
            200,
            json!({"projectSummaries":[{"id":"default"}],"nextToken":"page-0"}),
        ),
    );
    for page in 0..100 {
        let token = format!("page-{page}");
        let next = format!("page-{}", page + 1);
        put_override(
            &fixture,
            &format!("GET /projects?nextToken={token}"),
            json_response(200, json!({"projectSummaries":[],"nextToken":next})),
        );
    }

    let audit = audit(&verifier).await;
    assert!(audit.findings.iter().any(|finding| {
        finding.check == "C5" && finding.message.contains("pagination exceeded 100 pages")
    }));
    assert!(!audit
        .transient_errors
        .iter()
        .any(|error| error.check == "C5"));
}

#[tokio::test]
async fn denied_reads_are_findings_and_common_http_failures_are_classified() {
    for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
        let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
        put_override(
            &fixture,
            "GET /data-retention",
            ResponseTemplate::new(status.as_u16()).set_body_raw("not-json", "text/plain"),
        );
        let audit = audit(&verifier).await;
        assert!(
            audit.findings.iter().any(|finding| finding.check == "C2"),
            "HTTP {status}"
        );
        assert!(!audit
            .transient_errors
            .iter()
            .any(|error| error.check == "C2"));
    }

    for status in [
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
        put_override(
            &fixture,
            "GET /data-retention",
            json_response(status.as_u16(), json!({"message":"try later"})),
        );
        let audit = audit(&verifier).await;
        assert!(
            audit
                .transient_errors
                .iter()
                .any(|error| error.check == "C2"),
            "HTTP {status}"
        );
        assert!(!audit.findings.iter().any(|finding| finding.check == "C2"));
    }

    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /data-retention",
        json_response(404, json!({"__type":"ResourceNotFoundException"})),
    );
    let audit = audit(&verifier).await;
    assert!(audit.findings.iter().any(|finding| finding.check == "C2"));
}

#[tokio::test]
async fn observed_retention_storage_not_found_response_is_absent() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    let response = ResponseTemplate::new(404)
        .set_body_raw(
            r#"{"message":"No retention storage configuration exists for this scope and provider."}"#,
            "application/json",
        )
        .insert_header(
            "x-amzn-errortype",
            "ResourceNotFoundException:http://internal.amazon.com/coral/com.amazon.bedrock.build/",
        );
    put_override(
        &fixture,
        "GET /v1/data_retention/storage/anthropic",
        response.clone(),
    );
    put_override(&fixture, "GET /v1/data_retention/storage/openai", response);

    let audit = audit(&verifier).await;
    assert!(
        !audit.findings.iter().any(|finding| finding.check == "C3"),
        "the exact observed 404 response means storage is absent: {:?}",
        audit.findings
    );
    assert!(!audit
        .transient_errors
        .iter()
        .any(|error| error.check == "C3"));
}

#[tokio::test]
async fn retention_storage_other_404_responses_remain_findings() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /v1/data_retention/storage/anthropic",
        ResponseTemplate::new(404)
            .set_body_raw(
                r#"{"Code":"ValidationException","Message":"not configured"}"#,
                "application/json",
            )
            .insert_header("x-amzn-errortype", "ValidationException"),
    );

    let audit = audit(&verifier).await;
    assert!(audit.findings.iter().any(|finding| finding.check == "C3"));
}

#[tokio::test]
async fn retention_storage_absence_requires_404_and_matching_error_body() {
    for (status, error_type, body, expected) in [
        (
            404,
            Some("ResourceNotFoundException"),
            r#"{"Code":"ValidationException"}"#,
            VerificationFailureKind::Definitive,
        ),
        (
            403,
            Some("ResourceNotFoundException"),
            r#"{"Code":"ResourceNotFoundException"}"#,
            VerificationFailureKind::Definitive,
        ),
        (
            503,
            Some("ResourceNotFoundException"),
            r#"{"Code":"ResourceNotFoundException"}"#,
            VerificationFailureKind::Transient,
        ),
        (
            404,
            Some("ResourceNotFoundException"),
            "truncated",
            VerificationFailureKind::Transient,
        ),
        (
            404,
            None,
            r#"{"message":"not configured"}"#,
            VerificationFailureKind::Definitive,
        ),
        (
            404,
            Some("ResourceNotFoundException"),
            "[]",
            VerificationFailureKind::Definitive,
        ),
    ] {
        let audit = audit_with_http_error(
            "GET /v1/data_retention/storage/anthropic",
            status,
            error_type,
            body,
        )
        .await;
        assert_check_failure_kind(&audit, "C3", expected);
    }

    for (error_type, body) in [
        (
            Some("ResourceNotFoundException"),
            r#"{"message":"not configured"}"#,
        ),
        (None, r#"{"Code":"ResourceNotFoundException"}"#),
    ] {
        let audit = audit_with_http_error(
            "GET /v1/data_retention/storage/anthropic",
            404,
            error_type,
            body,
        )
        .await;
        assert!(
            !audit.findings.iter().any(|finding| finding.check == "C3"),
            "matching header or body type with a JSON object should mean absent: {:?}",
            audit.findings
        );
        assert!(!audit
            .transient_errors
            .iter()
            .any(|error| error.check == "C3"));
    }
}

#[tokio::test]
async fn effective_policy_absence_requires_400_and_matching_error_body() {
    for (status, body, expected) in [
        (
            403,
            r#"{"__type":"EffectivePolicyNotFoundException"}"#,
            VerificationFailureKind::Definitive,
        ),
        (
            503,
            r#"{"__type":"EffectivePolicyNotFoundException"}"#,
            VerificationFailureKind::Transient,
        ),
        (
            400,
            r#"{"__type":"AccessDeniedException"}"#,
            VerificationFailureKind::Definitive,
        ),
    ] {
        let audit = audit_with_http_error(
            "POST / organizations",
            status,
            Some("EffectivePolicyNotFoundException"),
            body,
        )
        .await;
        assert_check_failure_kind(&audit, "C7", expected);
    }

    for exception in [
        "EffectivePolicyNotFoundException",
        "AWSOrganizationsNotInUseException",
    ] {
        let body = format!(r#"{{"__type":"{exception}"}}"#);
        let audit = audit_with_http_error("POST / organizations", 400, None, &body).await;
        assert!(
            !audit.findings.iter().any(|finding| finding.check == "C7"),
            "documented exception in the body should mean absent: {:?}",
            audit.findings
        );
        assert!(!audit
            .transient_errors
            .iter()
            .any(|error| error.check == "C7"));
    }

    for (error_type, body, expected) in [
        (
            Some("EffectivePolicyNotFoundException"),
            r#"{"message":"not found"}"#,
            None,
        ),
        (
            Some("EffectivePolicyNotFoundException"),
            r#"{"__type":"AWSOrganizationsNotInUseException"}"#,
            Some(VerificationFailureKind::Definitive),
        ),
        (
            Some("EffectivePolicyNotFoundException"),
            "truncated",
            Some(VerificationFailureKind::Transient),
        ),
        (
            None,
            r#"{"message":"not found"}"#,
            Some(VerificationFailureKind::Definitive),
        ),
        (
            Some("AWSOrganizationsNotInUseException"),
            "[]",
            Some(VerificationFailureKind::Definitive),
        ),
    ] {
        let audit = audit_with_http_error("POST / organizations", 400, error_type, body).await;
        if let Some(expected) = expected {
            assert_check_failure_kind(&audit, "C7", expected);
        } else {
            assert!(
                !audit.findings.iter().any(|finding| finding.check == "C7"),
                "header-only exception with a JSON object should mean absent: {:?}",
                audit.findings
            );
            assert!(!audit
                .transient_errors
                .iter()
                .any(|error| error.check == "C7"));
        }
    }
}

#[tokio::test]
async fn default_project_response_must_identify_the_default_project() {
    for body in [
        json!({"dataRetention":{"mode":"inherit"}}),
        json!({"id":"other"}),
        json!({"id":"other","dataRetention":{"mode":"inherit"}}),
    ] {
        let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
        put_override(
            &fixture,
            "GET /projects/default",
            ResponseTemplate::new(200).set_body_json(body),
        );
        let audit = audit(&verifier).await;
        assert!(
            audit.findings.iter().any(|finding| finding.check == "C5"),
            "invalid project response passed: {:?}",
            audit.findings
        );
    }
}

#[tokio::test]
async fn default_project_response_must_be_an_object() {
    for body in [Value::Null, json!([]), json!("unexpected")] {
        let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
        put_override(
            &fixture,
            "GET /projects/default",
            ResponseTemplate::new(200).set_body_json(body),
        );
        let audit = audit(&verifier).await;
        assert!(
            audit.findings.iter().any(|finding| finding.check == "C5"),
            "non-object project response passed: {:?}",
            audit.findings
        );
    }
}

#[test]
fn aws_error_type_header_precedes_body_and_body_aliases_strip_hash_prefixes() {
    let observed_body =
        br#"{"message":"No retention storage configuration exists for this scope and provider."}"#;
    let observed_error = super::http_error(
        StatusCode::NOT_FOUND,
        observed_body,
        false,
        Some(
            "ResourceNotFoundException:http://internal.amazon.com/coral/com.amazon.bedrock.build/",
        ),
    );
    assert!(observed_error.is_service_code("ResourceNotFoundException"));

    let header_preferred = super::http_error(
        StatusCode::BAD_REQUEST,
        br#"{"Code":"BodyException"}"#,
        false,
        Some("AccessDeniedException:http://internal.amazon.com/coral/"),
    );
    assert!(header_preferred.is_service_code("AccessDeniedException"));

    for (body, expected) in [
        (
            br#"{"Code":"aws#ResourceNotFoundException"}"#.as_slice(),
            "ResourceNotFoundException",
        ),
        (
            br#"{"code":"aws#AccessDeniedException"}"#.as_slice(),
            "AccessDeniedException",
        ),
        (
            br#"{"__type":"aws#EffectivePolicyNotFoundException"}"#.as_slice(),
            "EffectivePolicyNotFoundException",
        ),
    ] {
        let error = super::http_error(StatusCode::BAD_REQUEST, body, false, None);
        assert!(error.is_service_code(expected), "{error}");
    }
}

#[tokio::test]
async fn logging_destinations_ignore_null_and_delivery_flags() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        json_response(
            200,
            json!({"loggingConfig":{"s3Config":null,"audioDataDeliveryEnabled":null}}),
        ),
    );

    let audit = audit(&verifier).await;
    assert!(
        !audit.findings.iter().any(|finding| finding.check == "C1"),
        "null destinations and delivery flags do not configure a sink: {:?}",
        audit.findings
    );
}

#[tokio::test]
async fn observed_cloudwatch_logging_shape_reports_only_cloudwatch_destination() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        ResponseTemplate::new(200).set_body_raw(
            r#"{"loggingConfig":{"cloudWatchConfig":{"logGroupName":"...","roleArn":"..."},"textDataDeliveryEnabled":true,"imageDataDeliveryEnabled":true,"embeddingDataDeliveryEnabled":true,"videoDataDeliveryEnabled":true}}"#,
            "application/json",
        ),
    );

    let audit = audit(&verifier).await;
    let logging_findings = audit
        .findings
        .iter()
        .filter(|finding| finding.check == "C1")
        .collect::<Vec<_>>();
    assert_eq!(logging_findings.len(), 1);
    assert!(logging_findings[0].message.contains("cloudWatchConfig"));
    assert!(!logging_findings[0].message.contains("s3Config"));
    assert!(!logging_findings[0]
        .message
        .contains("audioDataDeliveryEnabled"));
}

#[tokio::test]
async fn organizations_access_denied_on_bad_request_has_iam_remediation() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "POST / organizations",
        ResponseTemplate::new(400)
            .set_body_raw(
                r#"{"__type":"AccessDeniedException","message":"Access denied."}"#,
                "application/json",
            )
            .insert_header("x-amzn-errortype", "AccessDeniedException"),
    );

    let audit = audit(&verifier).await;
    let finding = audit
        .findings
        .iter()
        .find(|finding| finding.check == "C7")
        .expect("AccessDeniedException is a C7 finding");
    assert!(finding.message.contains("denied"), "{}", finding.message);
    assert!(
        finding.fix.contains("IAM policy")
            && finding
                .fix
                .contains("organizations:DescribeEffectivePolicy"),
        "{}",
        finding.fix
    );
}

#[tokio::test]
async fn timeout_and_undecodable_success_body_are_transient() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_millis(25)).await;
    put_override(
        &fixture,
        "GET /data-retention",
        ResponseTemplate::new(200)
            .set_delay(Duration::from_millis(100))
            .set_body_json(json!({"mode":"none"})),
    );
    let timeout_audit = audit(&verifier).await;
    assert!(timeout_audit
        .transient_errors
        .iter()
        .any(|error| error.check == "C2"));

    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /data-retention",
        ResponseTemplate::new(200).set_body_raw("not-json", "application/json"),
    );
    let audit = audit(&verifier).await;
    assert!(audit
        .transient_errors
        .iter()
        .any(|error| error.check == "C2"));
}

#[tokio::test]
async fn finding_is_never_replaced_by_a_later_transient_error() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        json_response(200, json!({"loggingConfig":{"s3Config":{}}})),
    );
    put_override(
        &fixture,
        "GET /data-retention",
        json_response(429, json!({"__type":"TooManyRequestsException"})),
    );
    let error = verifier
        .verify_region(&credentials(), REGION, &selectors())
        .await
        .expect_err("a dirty account must fail the gate");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error.to_string().contains("C1"));
    assert!(error.to_string().contains("C2"));
}

#[tokio::test]
async fn transient_error_on_clean_account_stays_retryable() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /data-retention",
        json_response(429, json!({"__type":"TooManyRequestsException"})),
    );
    let error = verifier
        .verify_region(&credentials(), REGION, &selectors())
        .await
        .expect_err("the account could not be fully read");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Transient
    );
}

#[tokio::test]
async fn audit_attempts_later_reads_after_an_earlier_finding() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(5)).await;
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        json_response(200, json!({"loggingConfig":{"cloudWatchConfig":{}}})),
    );
    let audit = audit(&verifier).await;
    assert!(audit.findings.iter().any(|finding| finding.check == "C1"));
    assert!(audit.swept_completely);
    assert!(audit.account_id.is_some(), "C0 still ran before C1");
    assert!(audit.findings.iter().any(|finding| finding.check == "C1"));
}

#[test]
fn malformed_sts_identity_is_not_treated_as_an_empty_account() {
    assert!(super::parse_sts_identity(b"not xml").is_err());
    assert!(super::parse_sts_identity(b"<Account>nope</Account><Arn>arn</Arn>").is_err());
    assert!(super::parse_sts_identity(
        b"<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/gm-miner</Arn><UserId>AIDAEXAMPLE</UserId>"
    )
    .is_err());
    assert!(super::parse_sts_identity(
        b"<Unrelated><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/gm-miner</Arn><UserId>AIDAEXAMPLE</UserId></Unrelated>"
    )
    .is_err());
    assert!(super::parse_sts_identity(
        b"<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>not-an-arn</Arn><UserId>AIDAEXAMPLE</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>"
    )
    .is_err());
    assert!(super::parse_sts_identity(
        b"<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::210987654321:user/gm-miner</Arn><UserId>AIDAEXAMPLE</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>"
    )
    .is_err());
    assert_eq!(
        super::parse_sts_identity(
            b"<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/gm-miner</Arn><UserId>AIDAEXAMPLE</UserId></GetCallerIdentityResult><ResponseMetadata><RequestId>abc</RequestId></ResponseMetadata></GetCallerIdentityResponse>"
        )
        .expect("valid STS response parses"),
        (
            "123456789012".to_owned(),
            "arn:aws:iam::123456789012:user/gm-miner".to_owned()
        )
    );
}

#[test]
fn region_and_selector_inputs_fail_closed() {
    assert!(!super::valid_region("us-east-2/path"));
    assert!(!super::valid_region("US-east-2"));
    assert!(!super::valid_selector(
        "arn:aws:bedrock:us-east-2:123:inference-profile/x"
    ));
    assert!(super::valid_selector(SELECTOR));
}
