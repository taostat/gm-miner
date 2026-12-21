#![expect(
    clippy::expect_used,
    reason = "wiremock test setup fails hard when its local fixture cannot be created"
)]

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use wiremock::{matchers::any, Mock, MockServer, Request, Respond, ResponseTemplate};

use super::{
    classify_verification_error, BedrockCredentials, BedrockVerifier, Endpoints,
    RegionVerificationInputs, VerificationFailureKind,
};

const REGION: &str = "us-east-2";
const BEDROCK: &str = "bedrock.amazonaws.com";
const SELECTOR: &str = "global.amazon.sample-model";
const CLOUDTRAIL_TARGET: &str =
    "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents";
const ORGANIZATIONS_REGION: &str = "us-east-1";
const DESCRIBE_EFFECTIVE_POLICY_TARGET: &str = "AWSOrganizationsV20161128.DescribeEffectivePolicy";

#[derive(Clone)]
struct Fixture {
    account_id: String,
    overrides: HashMap<String, ResponseTemplate>,
    history_responses: HashMap<String, Vec<ResponseTemplate>>,
    history_calls: HashMap<String, usize>,
    history_call_times: HashMap<String, Vec<Instant>>,
    unmatched_requests: Vec<String>,
}

struct FixtureResponder(Arc<Mutex<Fixture>>);

impl Respond for FixtureResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        if request_target(request) == Some(CLOUDTRAIL_TARGET) {
            return self.history_response(request);
        }
        self.account_response(request)
    }
}

impl FixtureResponder {
    fn history_response(&self, request: &Request) -> ResponseTemplate {
        let (region, event_name) = match cloudtrail_request_parts(request) {
            Ok(parts) => parts,
            Err(reason) => return unmatched_request(&self.0, request, reason),
        };
        let key = format!("{region}:{event_name}");
        let mut stored = self.0.lock().expect("fixture lock");
        stored
            .history_call_times
            .entry(key.clone())
            .or_default()
            .push(Instant::now());
        let current = {
            let index = stored.history_calls.entry(key.clone()).or_default();
            let current = *index;
            *index += 1;
            current
        };
        stored
            .history_responses
            .get(&key)
            .and_then(|responses| responses.get(current).or_else(|| responses.last()))
            .cloned()
            .unwrap_or_else(|| json_response(200, json!({"Events":[]})))
    }

    fn account_response(&self, request: &Request) -> ResponseTemplate {
        let fixture = self.0.lock().expect("fixture lock").clone();
        let route_key = match fixture_route_key(request, &fixture) {
            Ok(route_key) => route_key,
            Err(reason) => return unmatched_request(&self.0, request, reason),
        };
        let query_key = request
            .url
            .query()
            .map_or_else(|| route_key.clone(), |query| format!("{route_key}?{query}"));
        let response = if request.url.query().is_some() {
            fixture.overrides.get(&query_key)
        } else {
            fixture.overrides.get(&route_key)
        };
        if let Some(response) = response {
            return response.clone();
        }
        if request.url.query().is_some() {
            return unmatched_request(
                &self.0,
                request,
                "no response is configured for this exact query",
            );
        }
        match route_key.as_str() {
            "POST /" => ResponseTemplate::new(200).set_body_raw(
                format!(
                    "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>{}</Account><Arn>arn:aws:iam::{}:user/gm-miner</Arn><UserId>AIDAEXAMPLE</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>",
                    fixture.account_id, fixture.account_id
                ),
                "application/xml",
            ),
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
            "GET /projects/default" => {
                json_response(200, json!({"id":"default","dataRetention":{"mode":"inherit"}}))
            }
            "GET /enforcedGuardrailsConfiguration" => {
                json_response(200, json!({"guardrailsConfig":[]}))
            }
            "POST / organizations" => json_response(
                400,
                json!({"__type":"EffectivePolicyNotFoundException","message":"not found"}),
            ),
            "GET /inference-profiles/global.amazon.sample-model" => json_response(
                200,
                json!({
                    "inferenceProfileId":SELECTOR,
                    "type":"SYSTEM_DEFINED",
                    "status":"ACTIVE",
                    "models":[{"modelArn":format!("arn:aws:bedrock:{REGION}::foundation-model/amazon.sample-model")}]
                }),
            ),
            "POST /openai/v1/chat/completions" => json_response(
                200,
                json!({"model":"us.amazon.sample-model","usage":{"prompt_tokens":3,"completion_tokens":1}}),
            ),
            "POST /anthropic/v1/messages" => json_response(
                200,
                json!({"model":"us.anthropic.claude-haiku-5-5","usage":{"input_tokens":3,"output_tokens":1}}),
            ),
            _ => unmatched_request(
                &self.0,
                request,
                "no response is configured for this valid route",
            ),
        }
    }
}

fn request_target(request: &Request) -> Option<&str> {
    request
        .headers
        .get("x-amz-target")
        .and_then(|value| value.to_str().ok())
}

fn signature_scope(request: &Request) -> Option<(String, String)> {
    let authorization = request
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())?;
    let credential = authorization
        .split_once("Credential=")?
        .1
        .split(',')
        .next()?;
    let scope = credential.split('/').collect::<Vec<_>>();
    if scope.len() != 5
        || scope[0].is_empty()
        || scope[1].len() != 8
        || scope[2].is_empty()
        || scope[3].is_empty()
        || scope[4] != "aws4_request"
    {
        return None;
    }
    Some((scope[2].to_owned(), scope[3].to_owned()))
}

fn validate_targeted_json_request(
    request: &Request,
    expected_target: &str,
    expected_service: &str,
    expected_region: &str,
    expected_body: &Value,
) -> Result<(), &'static str> {
    if request.method.as_str() != "POST"
        || request.url.path() != "/"
        || request.url.query().is_some()
    {
        return Err("expected POST / for an AWS JSON target");
    }
    if request_target(request) != Some(expected_target) {
        return Err("AWS JSON target did not match");
    }
    if request
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        != Some("application/x-amz-json-1.1")
    {
        return Err("AWS JSON content type did not match");
    }
    let body: Value = serde_json::from_slice(&request.body)
        .map_err(|_| "AWS JSON request body was not valid JSON")?;
    if &body != expected_body {
        return Err("AWS JSON request body did not match");
    }
    let (region, service) = signature_scope(request).ok_or("AWS signature scope was missing")?;
    if service != expected_service || region != expected_region {
        return Err("AWS signature service or region did not match");
    }
    Ok(())
}

fn validate_sts_request(request: &Request) -> Result<(), &'static str> {
    if request.method.as_str() != "POST"
        || request.url.path() != "/"
        || request.url.query().is_some()
        || request_target(request).is_some()
        || request.body != b"Action=GetCallerIdentity&Version=2011-06-15"
    {
        return Err("STS request method, path, target, or body did not match");
    }
    if request
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        != Some("application/x-www-form-urlencoded; charset=utf-8")
    {
        return Err("STS content type did not match");
    }
    let (region, service) = signature_scope(request).ok_or("STS signature scope was missing")?;
    if service != "sts" || !matches!(region.as_str(), REGION | "us-east-1") {
        return Err("STS signing service or region did not match");
    }
    Ok(())
}

fn validate_bedrock_rest_request(
    request: &Request,
    method: &str,
    body: Option<&Value>,
) -> Result<(), &'static str> {
    if request.method.as_str() != method || request_target(request).is_some() {
        return Err("Bedrock REST method or target did not match");
    }
    if body.is_some() && request.url.query().is_some() {
        return Err("Bedrock REST request did not expect a query");
    }
    match body {
        Some(expected_body) => {
            let actual_body: Value = serde_json::from_slice(&request.body)
                .map_err(|_| "Bedrock REST request body was not valid JSON")?;
            if &actual_body != expected_body {
                return Err("Bedrock REST request body did not match");
            }
            if request
                .headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                != Some("application/json")
            {
                return Err("Bedrock REST content type did not match");
            }
        }
        None if !request.body.is_empty() => return Err("Bedrock REST body must be empty"),
        None => {}
    }
    let (region, service) =
        signature_scope(request).ok_or("Bedrock signature scope was missing")?;
    if service != "bedrock" || region != REGION {
        return Err("Bedrock signing service or region did not match");
    }
    Ok(())
}

fn fixture_route_key(request: &Request, fixture: &Fixture) -> Result<String, &'static str> {
    let target = request_target(request);
    if target == Some(DESCRIBE_EFFECTIVE_POLICY_TARGET) {
        validate_targeted_json_request(
            request,
            DESCRIBE_EFFECTIVE_POLICY_TARGET,
            "organizations",
            "us-east-1",
            &json!({
                "PolicyType":"BEDROCK_POLICY",
                "TargetId":fixture.account_id.clone()
            }),
        )?;
        return Ok("POST / organizations".to_owned());
    }
    if target.is_some() {
        return Err("unexpected AWS JSON target");
    }
    let path = request.url.path();
    match (request.method.as_str(), path) {
        ("POST", "/") => validate_sts_request(request)?,
        ("POST", "/openai/v1/chat/completions") => {
            validate_bedrock_rest_request(
                request,
                "POST",
                Some(&json!({
                    "model": SELECTOR,
                    "messages": [{"role":"user","content":"Reply with OK."}],
                    "max_completion_tokens":1,
                    "stream":false
                })),
            )?;
        }
        ("POST", "/anthropic/v1/messages") => {
            validate_bedrock_rest_request(
                request,
                "POST",
                Some(&json!({
                    "model":"us.anthropic.claude-haiku-5-5",
                    "max_tokens":1,
                    "messages":[{"role":"user","content":"Reply with OK."}],
                    "stream":false
                })),
            )?;
            if request
                .headers
                .get("anthropic-version")
                .and_then(|value| value.to_str().ok())
                != Some("2023-06-01")
            {
                return Err("Anthropic Messages version did not match");
            }
        }
        ("GET", _) => validate_bedrock_rest_request(request, "GET", None)?,
        _ => return Err("unexpected request method or path"),
    }
    let route_key = format!("{} {path}", request.method);
    Ok(route_key)
}

fn cloudtrail_request_parts(request: &Request) -> Result<(String, String), &'static str> {
    if request.method.as_str() != "POST"
        || request.url.path() != "/"
        || request.url.query().is_some()
    {
        return Err("CloudTrail LookupEvents must use POST /");
    }
    if request_target(request) != Some(CLOUDTRAIL_TARGET) {
        return Err("CloudTrail LookupEvents target did not match");
    }
    if request
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        != Some("application/x-amz-json-1.1")
    {
        return Err("CloudTrail LookupEvents content type did not match");
    }
    let (region, service) =
        signature_scope(request).ok_or("CloudTrail signature scope was missing")?;
    if service != "cloudtrail" {
        return Err("CloudTrail LookupEvents signing service did not match");
    }
    let body: Value = serde_json::from_slice(&request.body)
        .map_err(|_| "CloudTrail LookupEvents body was not valid JSON")?;
    let body_object = body
        .as_object()
        .ok_or("CloudTrail LookupEvents body must be an object")?;
    let expected_keys = if body_object.contains_key("NextToken") {
        [
            "LookupAttributes",
            "StartTime",
            "EndTime",
            "MaxResults",
            "NextToken",
        ]
        .as_slice()
    } else {
        ["LookupAttributes", "StartTime", "EndTime", "MaxResults"].as_slice()
    };
    if body_object.len() != expected_keys.len()
        || expected_keys
            .iter()
            .any(|key| !body_object.contains_key(*key))
    {
        return Err("CloudTrail LookupEvents body fields did not match");
    }
    if let Some(token) = body_object.get("NextToken") {
        if token.as_str().is_none_or(str::is_empty) {
            return Err("CloudTrail LookupEvents NextToken did not match");
        }
    }
    let start = body_object
        .get("StartTime")
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite() && *value >= 0.0)
        .ok_or("CloudTrail LookupEvents StartTime did not match")?;
    body_object
        .get("EndTime")
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite() && *value >= start)
        .ok_or("CloudTrail LookupEvents EndTime did not match")?;
    if body_object.get("MaxResults") != Some(&json!(50)) {
        return Err("CloudTrail LookupEvents MaxResults did not match");
    }
    let attributes = body_object
        .get("LookupAttributes")
        .and_then(Value::as_array)
        .filter(|attributes| attributes.len() == 1)
        .ok_or("CloudTrail LookupEvents LookupAttributes did not match")?;
    let attribute = attributes[0]
        .as_object()
        .ok_or("CloudTrail LookupEvents lookup attribute must be an object")?;
    if attribute.len() != 2 || attribute.get("AttributeKey") != Some(&json!("EventName")) {
        return Err("CloudTrail LookupEvents lookup attribute fields did not match");
    }
    let event_name = attribute
        .get("AttributeValue")
        .and_then(Value::as_str)
        .filter(|event_name| super::history::event_source_for_name(event_name).is_some())
        .ok_or("CloudTrail LookupEvents event name did not match the closed table")?;
    let event_source = super::history::event_source_for_name(event_name)
        .ok_or("CloudTrail LookupEvents event source did not match")?;
    if event_source == "organizations.amazonaws.com" && region != ORGANIZATIONS_REGION {
        return Err("Organizations history must be signed for us-east-1");
    }
    Ok((region, event_name.to_owned()))
}

fn unmatched_request(
    fixture: &Arc<Mutex<Fixture>>,
    request: &Request,
    reason: &str,
) -> ResponseTemplate {
    let target = request_target(request).unwrap_or("<none>");
    let path = request.url.path();
    let query = request.url.query().unwrap_or("");
    let body = String::from_utf8_lossy(&request.body);
    let message = format!(
        "unmatched test AWS request: {reason}; method={} path={} query={} target={} body={}",
        request.method, path, query, target, body
    );
    fixture
        .lock()
        .expect("fixture lock")
        .unmatched_requests
        .push(message.clone());
    json_response(500, json!({"message":message}))
}

fn json_response(status: u16, body: Value) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(body)
}

struct FixtureServer {
    inner: MockServer,
    fixture: Arc<Mutex<Fixture>>,
}

impl std::ops::Deref for FixtureServer {
    type Target = MockServer;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let unmatched = self
                .fixture
                .lock()
                .expect("fixture lock")
                .unmatched_requests
                .clone();
            assert!(unmatched.is_empty(), "unmatched requests: {unmatched:#?}");
        }
    }
}

async fn verifier_with_fixture(
    timeout: Duration,
) -> (BedrockVerifier, Arc<Mutex<Fixture>>, FixtureServer) {
    let server = MockServer::start().await;
    let fixture = Arc::new(Mutex::new(Fixture {
        account_id: "123456789012".to_owned(),
        overrides: HashMap::new(),
        history_responses: HashMap::new(),
        history_calls: HashMap::new(),
        history_call_times: HashMap::new(),
        unmatched_requests: Vec::new(),
    }));
    Mock::given(any())
        .respond_with(FixtureResponder(Arc::clone(&fixture)))
        .mount(&server)
        .await;
    let client = super::build_verifier_client(timeout, false).expect("test HTTP client");
    let base = server.uri();
    let verifier = BedrockVerifier::with_client_and_endpoints(
        client,
        Endpoints {
            bedrock: Some(base.clone()),
            bedrock_runtime: Some(base.clone()),
            sts: Some(base.clone()),
            organizations: Some(base.clone()),
            cloudtrail: Some(base.clone()),
        },
    );
    (
        verifier,
        Arc::clone(&fixture),
        FixtureServer {
            inner: server,
            fixture,
        },
    )
}

async fn verifier_with_default_fixture() -> (BedrockVerifier, Arc<Mutex<Fixture>>, FixtureServer) {
    verifier_with_fixture(Duration::from_secs(5)).await
}

fn credentials() -> BedrockCredentials {
    BedrockCredentials::new("AKIATEST", "test-secret")
}

fn selectors() -> Vec<String> {
    vec![SELECTOR.to_owned()]
}

fn binding_inputs(verify_regions: &[&str]) -> RegionVerificationInputs {
    binding_inputs_for(&selectors(), verify_regions, &["none"])
}

fn binding_inputs_for(
    selectors: &[String],
    verify_regions: &[&str],
    retention_modes: &[&str],
) -> RegionVerificationInputs {
    RegionVerificationInputs {
        selectors: selectors.to_vec(),
        selector_verify_regions: selectors
            .iter()
            .map(|selector| {
                (
                    selector.clone(),
                    Some(
                        verify_regions
                            .iter()
                            .map(|region| (*region).to_owned())
                            .collect(),
                    ),
                )
            })
            .collect(),
        retention_modes: retention_modes
            .iter()
            .map(|mode| (*mode).to_owned())
            .collect(),
        ..RegionVerificationInputs::default()
    }
}

async fn audit(verifier: &BedrockVerifier) -> super::BedrockAudit {
    verifier
        .audit_region_with_binding_inputs(&credentials(), REGION, &binding_inputs(&[REGION]))
        .await
        .expect("valid test region and endpoints")
}

async fn history(verifier: &BedrockVerifier) -> anyhow::Result<super::BedrockHistoryAuditReport> {
    verifier
        .audit_history(&credentials(), &[REGION.to_owned()], &["none"])
        .await
}

async fn capture(verifier: &BedrockVerifier, modes: &[&str]) -> anyhow::Result<()> {
    verifier
        .verify_capture_settings_with_retention_modes(&credentials(), REGION, modes, &|| {})
        .await
}

async fn poll(verifier: &BedrockVerifier) -> anyhow::Result<super::BedrockHistoryPoll> {
    let now = SystemTime::now();
    verifier
        .verify_since_at_with_binding_inputs(
            &credentials(),
            REGION,
            Some(now - Duration::from_secs(60)),
            now,
            &binding_inputs(&[REGION]),
            &|| {},
        )
        .await
}

#[tokio::test]
async fn an_empty_selector_list_does_not_select_a_profile_implicitly() {
    let (verifier, _fixture, server) = verifier_with_default_fixture().await;
    let audit = verifier
        .audit_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs_for(&[], &[REGION], &["none"]),
        )
        .await
        .expect("valid region audit");
    assert!(audit
        .findings
        .iter()
        .any(|finding| finding.check == "C8" && finding.selector.is_none()));
    assert!(!server
        .received_requests()
        .await
        .expect("recorded AWS requests")
        .iter()
        .any(|request| request.url.path().starts_with("/inference-profiles/")));
}

#[tokio::test]
async fn inference_profile_regions_must_be_covered_by_binding_rows() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let local_model = format!("arn:aws:bedrock:{REGION}::foundation-model/amazon.sample-a-v1:0");
    put_profile_models(
        &fixture,
        &[
            &local_model,
            "arn:aws:bedrock:us-west-2::foundation-model/amazon.sample-b-v1:0:24k",
        ],
    );

    let error = verifier
        .verify_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs(&[REGION]),
            &|| {},
        )
        .await
        .expect_err("an uncovered inference profile region fails");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error.to_string().contains("us-west-2"), "{error:#}");

    verifier
        .verify_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs(&[REGION, "us-west-2"]),
            &|| {},
        )
        .await
        .expect("the binding covers every profile model region");
}

#[tokio::test]
async fn a_missing_selector_entry_allows_only_the_local_region() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let mut inputs = binding_inputs(&[REGION]);
    inputs.selector_verify_regions.clear();
    verifier
        .verify_region_with_binding_inputs(&credentials(), REGION, &inputs, &|| {})
        .await
        .expect("the default profile routes locally");

    put_profile_models(
        &fixture,
        &["arn:aws:bedrock:us-west-2::foundation-model/amazon.sample-model"],
    );
    let error = verifier
        .verify_region_with_binding_inputs(&credentials(), REGION, &inputs, &|| {})
        .await
        .expect_err("a missing entry does not authorize other destinations");
    assert!(error.to_string().contains("us-west-2"), "{error:#}");
}

#[tokio::test]
async fn inference_profile_destinations_follow_the_serving_region() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let local_model = format!("arn:aws:bedrock:{REGION}::foundation-model/amazon.sample-model");
    put_profile_models(
        &fixture,
        &[
            &local_model,
            "arn:aws:bedrock:us-east-1::foundation-model/amazon.sample-model",
            "arn:aws:bedrock:us-west-2::foundation-model/amazon.sample-model",
        ],
    );
    let mut row = super::BedrockBindingV2 {
        provider: "amazon".into(),
        model: "sample-model".into(),
        endpoint: super::BedrockBindingEndpoint::Runtime,
        api_format: super::BedrockApiFormat::OpenAiChat,
        upstream_model: SELECTOR.into(),
        response_model: "amazon.sample-model".into(),
        region: "us-west-2".into(),
        verify_regions: vec!["us-west-2".into(), REGION.into()],
        retention_modes: vec!["none".into()],
        revision: 1,
    };
    let inputs = super::runtime_verification_inputs([&row].into_iter()).expect("regional inputs");
    let audit = verifier
        .audit_region_with_binding_inputs(&credentials(), REGION, &inputs[REGION])
        .await
        .expect("regional audit");
    assert!(audit.passed(), "{audit:?}");

    row.region = REGION.into();
    let updated = super::runtime_verification_inputs([&row].into_iter()).expect("regional inputs");
    let error = verifier
        .verify_region_with_binding_inputs(&credentials(), REGION, &updated[REGION], &|| {})
        .await
        .expect_err("profile destinations from the new serving region");
    assert!(error.to_string().contains("us-east-1"), "{error:#}");
    assert_ne!(inputs[REGION], updated[REGION]);
}

#[tokio::test]
async fn inference_profile_with_malformed_model_arn_fails_definitively() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_profile_models(&fixture, &["not-an-arn"]);
    let error = verifier
        .verify_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs(&[REGION]),
            &|| {},
        )
        .await
        .expect_err("malformed model ARNs cannot establish covered regions");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error.to_string().contains("empty or malformed model list"));
}

fn put_profile_models(fixture: &Arc<Mutex<Fixture>>, model_arns: &[&str]) {
    let models = model_arns
        .iter()
        .map(|model_arn| json!({"modelArn": *model_arn}))
        .collect::<Vec<_>>();
    put_override(
        fixture,
        "GET /inference-profiles/global.amazon.sample-model",
        json_response(
            200,
            json!({
                "inferenceProfileId":SELECTOR,
                "type":"SYSTEM_DEFINED",
                "status":"ACTIVE",
                "models":models
            }),
        ),
    );
}

fn put_override(fixture: &Arc<Mutex<Fixture>>, key: &str, response: ResponseTemplate) {
    fixture
        .lock()
        .expect("fixture lock")
        .overrides
        .insert(key.to_owned(), response);
}

fn history_request_key(request: &Request) -> String {
    cloudtrail_request_parts(request).map_or_else(
        |_| "unknown".to_owned(),
        |(region, event_name)| format!("{region}:{event_name}"),
    )
}

fn put_history_responses(
    fixture: &Arc<Mutex<Fixture>>,
    region: &str,
    event_name: &str,
    responses: Vec<ResponseTemplate>,
) {
    fixture
        .lock()
        .expect("fixture lock")
        .history_responses
        .insert(format!("{region}:{event_name}"), responses);
}

fn put_history_events(
    fixture: &Arc<Mutex<Fixture>>,
    region: &str,
    events: impl IntoIterator<Item = Value>,
) {
    let mut grouped = HashMap::<String, Vec<Value>>::new();
    for event in events {
        let event_name = event
            .get("EventName")
            .and_then(Value::as_str)
            .expect("test event has an EventName")
            .to_owned();
        grouped.entry(event_name).or_default().push(event);
    }
    for (event_name, events) in grouped {
        put_history_responses(
            fixture,
            region,
            &event_name,
            vec![cloudtrail_response(events, None)],
        );
    }
}

fn cloudtrail_response(
    events: impl IntoIterator<Item = Value>,
    next_token: Option<&str>,
) -> ResponseTemplate {
    let events = events.into_iter().collect::<Vec<_>>();
    let mut body = json!({"Events":events});
    if let Some(next_token) = next_token {
        body["NextToken"] = json!(next_token);
    }
    json_response(200, body)
}

fn cloudtrail_event(
    source: &str,
    event_name: &str,
    region: &str,
    request_parameters: Option<Value>,
    error_code: Option<&str>,
) -> Value {
    let mut detail = json!({
        "eventSource":source,
        "eventName":event_name,
        "awsRegion":region,
        "errorCode":null,
        "userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::123456789012:user/operator"},
    });
    if let Some(parameters) = request_parameters {
        detail["requestParameters"] = parameters;
    }
    if let Some(error_code) = error_code {
        detail["errorCode"] = json!(error_code);
    }
    json!({
        "EventSource":source,
        "EventName":event_name,
        "EventTime":1_796_724_000.125,
        "CloudTrailEvent":detail.to_string(),
    })
}

fn bedrock_event(event_name: &str, request_parameters: Option<Value>) -> Value {
    cloudtrail_event(BEDROCK, event_name, REGION, request_parameters, None)
}

async fn audit_with_http_error(
    key: &str,
    status: u16,
    error_type: Option<&str>,
    body: &str,
) -> super::BedrockAudit {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
async fn ambiguous_account_retention_cannot_admit_a_region() {
    let audit = audit_with_http_error(
        "GET /data-retention",
        200,
        None,
        r#"{"mode":"default","mode":"none"}"#,
    )
    .await;
    assert!(!audit.passed());
}

#[tokio::test]
async fn clean_account_passes_every_check() {
    let (verifier, _, _server) = verifier_with_default_fixture().await;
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
async fn capture_settings_pass_when_logging_and_retention_are_clean() {
    let (verifier, _, _server) = verifier_with_default_fixture().await;
    assert!(capture(&verifier, &["none"]).await.is_ok());
}

#[tokio::test]
async fn account_mode_must_remain_in_the_binding_set_after_admission() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let set_mode = |mode: &str| {
        put_override(
            &fixture,
            "GET /data-retention",
            json_response(200, json!({"mode":mode})),
        );
    };
    set_mode("aws_review");
    capture(&verifier, &["aws_review"])
        .await
        .expect("allowed mode");
    set_mode("default");
    let error = capture(&verifier, &["aws_review"])
        .await
        .expect_err("changed account mode");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
}

#[tokio::test]
async fn account_retention_rejects_default_when_only_none_is_allowed() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /data-retention",
        json_response(200, json!({"mode":"default"})),
    );
    let error = capture(&verifier, &["none"])
        .await
        .expect_err("default is outside the shared retention modes");
    assert!(error.to_string().contains("allowed mode(s) are none"));
    assert!(error.to_string().contains("--mode none"));
}

#[tokio::test]
async fn default_account_and_project_retention_pass_when_both_modes_are_allowed() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /data-retention",
        json_response(200, json!({"mode":"default"})),
    );
    put_override(
        &fixture,
        "GET /projects/default",
        json_response(
            200,
            json!({"id":"default","dataRetention":{"mode":"default"}}),
        ),
    );
    verifier
        .verify_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs_for(&selectors(), &[REGION], &["default", "none"]),
            &|| {},
        )
        .await
        .expect("default is allowed by every binding in the region");
}

#[tokio::test]
async fn account_retention_fails_when_bindings_disagree_on_the_account_mode() {
    let (verifier, _, _server) = verifier_with_default_fixture().await;
    let error = capture(&verifier, &["default"])
        .await
        .expect_err("the intersection excludes the account's none mode");
    assert!(error.to_string().contains("allowed mode(s) are default"));
}

#[tokio::test]
async fn account_retention_fails_when_binding_intersection_is_empty() {
    let (verifier, _fixture, server) = verifier_with_default_fixture().await;
    let error = capture(&verifier, &[])
        .await
        .expect_err("no account mode is shared by every binding");
    assert!(error
        .to_string()
        .contains("no shared supported data-retention mode"));
    assert!(error.to_string().contains("Update the Runtime bindings"));
    let requests = server.received_requests().await.expect("recorded requests");
    assert!(!requests
        .iter()
        .any(|request| request.url.path() == "/data-retention"));
}

#[test]
fn retention_fix_keeps_explanatory_text_outside_the_command() {
    let modes = ["default", "none"];
    let command = "aws bedrock put-account-data-retention --mode default --region us-east-2";
    assert_eq!(super::retention_modes_fix(REGION, &modes), command);
    let project = super::default_project_fix(REGION, &modes);
    assert!(project.contains(&format!("`{command}`")));
    assert!(project.contains("default, none"));
}

#[tokio::test]
async fn default_project_retention_names_the_region_allowed_modes() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /projects/default",
        json_response(
            200,
            json!({"id":"default","dataRetention":{"mode":"default"}}),
        ),
    );
    let error = verifier
        .verify_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs(&[REGION]),
            &|| {},
        )
        .await
        .expect_err("default project retention must use an allowed mode");
    assert!(error.to_string().contains("C5"));
    assert!(error
        .to_string()
        .contains("allowed explicit mode(s) are inherit or none"));
    assert!(error.to_string().contains("--mode none"));
}

#[tokio::test]
async fn capture_settings_reject_configured_logging() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        json_response(200, json!({"loggingConfig":{"s3Config":{}}})),
    );
    let error = capture(&verifier, &["none"])
        .await
        .expect_err("configured logging is a finding");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
}

#[tokio::test]
async fn capture_settings_reject_retention_inherit() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /data-retention",
        json_response(200, json!({"mode":"inherit"})),
    );
    let error = capture(&verifier, &["none"])
        .await
        .expect_err("only mode none passes");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
}

#[tokio::test]
async fn capture_settings_classify_access_denied_as_definitive() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        json_response(403, json!({"message":"denied"})),
    );
    let error = capture(&verifier, &["none"])
        .await
        .expect_err("access denied is a definitive failure");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
}

#[tokio::test]
async fn capture_settings_classify_throttle_server_and_timeout_as_transient() {
    for status in [429, 500] {
        let (verifier, fixture, _server) = verifier_with_default_fixture().await;
        put_override(
            &fixture,
            "GET /logging/modelinvocations",
            json_response(status, json!({"message":"temporary"})),
        );
        let error = capture(&verifier, &["none"])
            .await
            .expect_err("throttling and server failures are transient");
        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Transient
        );
    }

    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_millis(50)).await;
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        ResponseTemplate::new(200).set_delay(Duration::from_millis(200)),
    );
    let error = capture(&verifier, &["none"])
        .await
        .expect_err("a timed out check is transient");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Transient
    );
}

#[tokio::test]
async fn capture_gate_returns_before_a_delayed_retention_read() {
    let (verifier, fixture, server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        json_response(200, json!({"loggingConfig":{"cloudWatchConfig":{}}})),
    );
    put_override(
        &fixture,
        "GET /data-retention",
        ResponseTemplate::new(200)
            .set_delay(Duration::from_secs(3))
            .set_body_json(json!({"mode":"none"})),
    );
    let error = tokio::time::timeout(
        Duration::from_millis(250),
        verifier.verify_capture_settings_with_retention_modes(
            &credentials(),
            REGION,
            &["none"],
            &|| {},
        ),
    )
    .await
    .expect("the C1 finding returns before the delayed C2 read")
    .expect_err("configured logging is definitive");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/data-retention")
            .count(),
        0
    );
}

#[tokio::test]
async fn chat_completion_probe_signs_the_documented_runtime_request() {
    let (verifier, _, server) = verifier_with_default_fixture().await;
    let echoed = verifier
        .chat_completion_model_echo(&credentials(), REGION, SELECTOR)
        .await
        .expect("the test model probe returns its raw model identifier");
    assert_eq!(echoed, "us.amazon.sample-model");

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
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "POST /openai/v1/chat/completions",
        json_response(
            200,
            json!({"id":"chatcmpl-example","usage":{"prompt_tokens":3,"completion_tokens":1}}),
        ),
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
async fn chat_completion_probe_requires_usage_with_the_echo() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    for body in [
        json!({"model":SELECTOR}),
        json!({"model":SELECTOR,"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":5}}),
    ] {
        put_override(
            &fixture,
            "POST /openai/v1/chat/completions",
            json_response(200, body),
        );
        verifier
            .chat_completion_model_echo(&credentials(), REGION, SELECTOR)
            .await
            .expect_err("a matching model requires valid Chat usage");
    }
}

#[tokio::test]
async fn chat_completion_probe_rejects_an_explicit_error_before_model_echo() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "POST /openai/v1/chat/completions",
        json_response(
            200,
            json!({
                "model": SELECTOR,
                "usage": {"prompt_tokens": 3, "completion_tokens": 1},
                "error": {"message": "reported failure"},
            }),
        ),
    );
    let error = verifier
        .chat_completion_model_echo(&credentials(), REGION, SELECTOR)
        .await
        .expect_err("an explicit Chat error is not a successful probe");
    let diagnostic = error.to_string();
    assert!(diagnostic.contains("reported an error"), "{diagnostic}");
    assert!(!diagnostic.contains("reported failure"));
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Transient
    );
}

#[tokio::test]
async fn anthropic_messages_probe_signs_the_runtime_messages_request() {
    let (verifier, _, server) = verifier_with_default_fixture().await;
    let echoed = verifier
        .anthropic_messages_model_echo(&credentials(), REGION, "us.anthropic.claude-haiku-5-5")
        .await
        .expect("the test Messages probe returns its raw model identifier");
    assert_eq!(echoed, "us.anthropic.claude-haiku-5-5");

    let requests = server.received_requests().await.expect("recorded requests");
    let probe = requests
        .iter()
        .find(|request| request.url.path() == "/anthropic/v1/messages")
        .expect("the documented Anthropic Messages path was called");
    assert_eq!(probe.method.as_str(), "POST");
    let body: Value = serde_json::from_slice(&probe.body).expect("JSON request body");
    assert_eq!(
        body,
        json!({
            "model": "us.anthropic.claude-haiku-5-5",
            "max_tokens": 1,
            "messages": [{"role":"user","content":"Reply with OK."}],
            "stream": false,
        })
    );
    assert_eq!(
        probe
            .headers
            .get("anthropic-version")
            .and_then(|value| value.to_str().ok()),
        Some("2023-06-01")
    );
    let authorization = probe
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .expect("SigV4 authorization header");
    assert!(authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIATEST/"));
    assert!(authorization.contains("/us-east-2/bedrock/aws4_request"));
}

#[tokio::test]
async fn anthropic_messages_probe_requires_a_model_echo() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "POST /anthropic/v1/messages",
        json_response(
            200,
            json!({"id":"msg_example","usage":{"input_tokens":3,"output_tokens":1}}),
        ),
    );
    let error = verifier
        .anthropic_messages_model_echo(&credentials(), REGION, "us.anthropic.claude-haiku-5-5")
        .await
        .expect_err("a response without model identity is not a successful probe");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Transient
    );
}

#[tokio::test]
async fn anthropic_messages_probe_requires_usage_with_the_echo() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let model = "us.anthropic.claude-haiku-5-5";
    for body in [
        json!({"model":model}),
        json!({"model":model,"usage":{"input_tokens":3}}),
    ] {
        put_override(
            &fixture,
            "POST /anthropic/v1/messages",
            json_response(200, body),
        );
        verifier
            .anthropic_messages_model_echo(&credentials(), REGION, model)
            .await
            .expect_err("a matching model requires valid Messages usage");
    }
}

#[tokio::test]
async fn anthropic_messages_probe_rejects_an_error_with_a_matching_model() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "POST /anthropic/v1/messages",
        json_response(
            200,
            json!({
                "type": "error",
                "usage": {"input_tokens": 3, "output_tokens": 1},
                "error": {"type": "api_error", "message": "reported failure"},
                "model": "us.anthropic.claude-haiku-5-5",
            }),
        ),
    );
    let error = verifier
        .anthropic_messages_model_echo(&credentials(), REGION, "us.anthropic.claude-haiku-5-5")
        .await
        .expect_err("a typed Anthropic error is not a successful probe");
    let diagnostic = error.to_string();
    assert!(diagnostic.contains("reported an error"), "{diagnostic}");
    assert!(!diagnostic.contains("reported failure"));
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Transient
    );
}

#[tokio::test]
async fn runtime_inference_probes_require_status_200_and_json_media_type() {
    let probes = [
        (
            "POST /openai/v1/chat/completions",
            r#"{"model":"us.amazon.sample-model","usage":{"prompt_tokens":3,"completion_tokens":1}}"#,
            false,
        ),
        (
            "POST /anthropic/v1/messages",
            r#"{"model":"us.anthropic.claude-haiku-5-5","usage":{"input_tokens":3,"output_tokens":1}}"#,
            true,
        ),
    ];
    for (path, body, anthropic) in probes {
        for (status, media_type) in [(201, "application/json"), (200, "text/plain")] {
            let (verifier, fixture, _server) = verifier_with_default_fixture().await;
            put_override(
                &fixture,
                path,
                ResponseTemplate::new(status).set_body_raw(body, media_type),
            );
            let result = if anthropic {
                verifier
                    .anthropic_messages_model_echo(
                        &credentials(),
                        REGION,
                        "us.anthropic.claude-haiku-5-5",
                    )
                    .await
            } else {
                verifier
                    .chat_completion_model_echo(&credentials(), REGION, SELECTOR)
                    .await
            };
            assert!(
                result.is_err(),
                "the {path} probe must reject HTTP {status} with {media_type}"
            );
        }
    }
}

#[tokio::test]
async fn chat_completion_redirect_is_a_failed_call_and_is_not_followed() {
    let (verifier, fixture, server) = verifier_with_default_fixture().await;
    let location = format!("{}/redirect-target", server.uri());
    put_override(
        &fixture,
        "POST /openai/v1/chat/completions",
        ResponseTemplate::new(302).insert_header("Location", location),
    );

    let error = verifier
        .chat_completion_model_echo(&credentials(), REGION, SELECTOR)
        .await
        .expect_err("a redirect response must fail the model check");
    assert!(error.to_string().contains("302"), "{error}");

    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(requests.len(), 1, "the redirect target is not requested");
    assert_eq!(requests[0].url.path(), "/openai/v1/chat/completions");
}

#[tokio::test]
async fn every_check_rejects_its_dirty_state() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
        "GET /inference-profiles/global.amazon.sample-model",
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
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /projects",
        json_response(
            200,
            json!({"projectSummaries":[{"id":"default"}],"nextToken":"page-1"}),
        ),
    );
    put_override(
        &fixture,
        "GET /projects?nextToken=page-1",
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
    let (verifier, fixture, server) = verifier_with_default_fixture().await;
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
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
    let (verifier, fixture, server) = verifier_with_default_fixture().await;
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
    let (verifier, fixture, server) = verifier_with_default_fixture().await;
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
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
        let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
        let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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

    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
        let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
        let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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

/// A denied check read fails the fast check outright, even when the denial
/// arrives under a retryable status with an unreadable body.
#[tokio::test]
async fn a_denied_check_read_fails_the_fast_check_definitively() {
    for (status, error_type) in [
        (400, "UnauthorizedOperation"),
        (503, "AccessDeniedException:http://internal.amazon.com/"),
        (500, "UnrecognizedClientException"),
    ] {
        let (verifier, fixture, _server) = verifier_with_default_fixture().await;
        put_override(
            &fixture,
            "GET /logging/modelinvocations",
            ResponseTemplate::new(status)
                .insert_header("x-amzn-ErrorType", error_type)
                .set_body_raw("denied", "text/plain"),
        );
        let error = capture(&verifier, &["none"])
            .await
            .expect_err("a denied read cannot pass");
        assert_eq!(
            crate::classify_verification_error(&error),
            crate::VerificationFailureKind::Definitive,
            "{status} {error_type}: {error:#}"
        );
    }
}

/// A denial named in the header is kept when the body cannot be read, and
/// counts under a success status too.
#[tokio::test]
async fn a_header_denial_is_definitive_whatever_the_body_or_status() {
    for response in [
        ResponseTemplate::new(503)
            .insert_header("x-amzn-ErrorType", "AccessDeniedException")
            .set_body_raw(vec![b'x'; 2 * 1024 * 1024], "application/json"),
        ResponseTemplate::new(200)
            .insert_header("x-amzn-ErrorType", "AccessDeniedException")
            .set_body_json(json!({})),
        ResponseTemplate::new(200).set_body_json(json!({"__type":"AccessDeniedException"})),
        ResponseTemplate::new(503)
            .insert_header(
                "x-amzn-ErrorType",
                "com.amazonaws.bedrock#AccessDeniedException:http://internal/",
            )
            .set_body_json(json!({})),
        ResponseTemplate::new(503).set_body_json(json!({
            "__type":"com.amazonaws.bedrock#AccessDeniedException:http://internal/"
        })),
    ] {
        let (verifier, fixture, _server) = verifier_with_default_fixture().await;
        put_override(&fixture, "GET /logging/modelinvocations", response);
        let error = capture(&verifier, &["none"])
            .await
            .expect_err("a denied read cannot pass");
        assert_eq!(
            crate::classify_verification_error(&error),
            crate::VerificationFailureKind::Definitive,
            "{error:#}"
        );
    }
}

#[tokio::test]
async fn an_sts_error_document_under_a_success_status_is_a_denial() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "POST /",
        ResponseTemplate::new(200).set_body_raw(
            "<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>",
            "text/xml",
        ),
    );
    let error = verifier
        .verify_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs(&[REGION]),
            &|| {},
        )
        .await
        .expect_err("a denied identity read cannot pass");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error.to_string().contains("C0"), "{error:#}");
}

/// Runs `sweep`, which has one call fail transiently and a later call held
/// for three seconds, and asserts the caller heard about the failure while
/// the held call was still outstanding, and only once.
async fn assert_reported_before_the_sweep_returns<F, Fut>(sweep: F)
where
    F: FnOnce(Arc<dyn Fn() + Send + Sync>) -> Fut,
    Fut: std::future::Future<Output = bool> + Send + 'static,
{
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let reported = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&reported);
    let sweep = tokio::spawn(sweep(Arc::new(move || {
        seen.fetch_add(1, SeqCst);
    })));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while reported.load(SeqCst) == 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(reported.load(SeqCst), 1);
    assert!(
        !sweep.is_finished(),
        "reported before the held call returned"
    );
    assert!(sweep.await.expect("sweep task"), "the sweep fails");
    assert_eq!(reported.load(SeqCst), 1);
}

fn held_response() -> ResponseTemplate {
    ResponseTemplate::new(404)
        .set_delay(Duration::from_secs(3))
        .insert_header("x-amzn-ErrorType", "ResourceNotFoundException")
        .set_body_json(json!({"__type":"ResourceNotFoundException"}))
}

#[tokio::test]
async fn an_incomplete_check_is_reported_before_the_sweep_returns() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(10)).await;
    put_override(
        &fixture,
        "POST /",
        ResponseTemplate::new(500).set_body_raw(
            "<Error><Code>InternalFailure</Code></Error>",
            "application/xml",
        ),
    );
    put_override(
        &fixture,
        "GET /data-retention",
        ResponseTemplate::new(200)
            .set_delay(Duration::from_secs(3))
            .set_body_json(json!({"mode":"none"})),
    );
    assert_reported_before_the_sweep_returns(|report| async move {
        verifier
            .verify_region_with_binding_inputs(
                &credentials(),
                REGION,
                &binding_inputs(&[REGION]),
                &*report,
            )
            .await
            .is_err()
    })
    .await;
}

/// Within one check that makes several calls, the first incomplete call is
/// reported before the next call returns.
#[tokio::test]
async fn an_incomplete_call_inside_a_multi_call_check_is_reported_at_once() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(10)).await;
    put_override(
        &fixture,
        "GET /v1/data_retention/storage/anthropic",
        json_response(503, json!({"message":"unavailable"})),
    );
    put_override(
        &fixture,
        "GET /v1/data_retention/storage/openai",
        held_response(),
    );
    assert_reported_before_the_sweep_returns(|report| async move {
        verifier
            .verify_region_with_binding_inputs(
                &credentials(),
                REGION,
                &binding_inputs(&[REGION]),
                &*report,
            )
            .await
            .is_err()
    })
    .await;
}

#[tokio::test]
async fn an_incomplete_history_lookup_is_reported_before_the_poll_returns() {
    let (verifier, fixture, _server) = verifier_with_fixture(Duration::from_secs(10)).await;
    put_history_responses(
        &fixture,
        REGION,
        "PutModelInvocationLoggingConfiguration",
        vec![json_response(503, json!({"message":"unavailable"}))],
    );
    put_history_responses(
        &fixture,
        REGION,
        "DeleteModelInvocationLoggingConfiguration",
        vec![cloudtrail_response(Vec::new(), None).set_delay(Duration::from_secs(3))],
    );
    assert_reported_before_the_sweep_returns(|report| async move {
        verifier
            .verify_since_at_with_binding_inputs(
                &credentials(),
                REGION,
                Some(SystemTime::now() - Duration::from_secs(60)),
                SystemTime::now(),
                &binding_inputs(&[REGION]),
                &*report,
            )
            .await
            .is_err()
    })
    .await;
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

    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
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
async fn region_gate_returns_before_a_delayed_retention_read() {
    let (verifier, fixture, server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        json_response(200, json!({"loggingConfig":{"s3Config":{}}})),
    );
    put_override(
        &fixture,
        "GET /data-retention",
        ResponseTemplate::new(200)
            .set_delay(Duration::from_secs(3))
            .set_body_json(json!({"mode":"none"})),
    );
    let error = tokio::time::timeout(
        Duration::from_millis(250),
        verifier.verify_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs(&[REGION]),
            &|| {},
        ),
    )
    .await
    .expect("the C1 finding returns before the delayed C2 read")
    .expect_err("a dirty account must fail the gate");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error.to_string().contains("C1"));
    assert!(!error.to_string().contains("C2"));
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/data-retention")
            .count(),
        0
    );
}

#[tokio::test]
async fn a_later_finding_remains_definitive_after_an_earlier_transient_read() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "POST /",
        ResponseTemplate::new(500).set_body_raw(
            "<Error><Code>InternalFailure</Code></Error>",
            "application/xml",
        ),
    );
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        json_response(200, json!({"loggingConfig":{"s3Config":{}}})),
    );

    let error = verifier
        .verify_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs(&[REGION]),
            &|| {},
        )
        .await
        .expect_err("the C1 finding is definitive after a transient C0 read");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error.to_string().contains("C1"));
    assert!(error.to_string().contains("C0"));
}

#[tokio::test]
async fn region_gate_stops_paginated_reads_after_a_finding() {
    let (verifier, fixture, server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /trusted-access-programs",
        json_response(
            200,
            json!({
                "programSummaries":[{"programId":"program-a","status":"enabled"}],
                "nextToken":"page-2"
            }),
        ),
    );
    put_override(
        &fixture,
        "GET /trusted-access-programs?nextToken=page-2",
        ResponseTemplate::new(200)
            .set_delay(Duration::from_secs(3))
            .set_body_json(json!({"programSummaries":[]})),
    );

    let error = tokio::time::timeout(
        Duration::from_millis(250),
        verifier.verify_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs(&[REGION]),
            &|| {},
        ),
    )
    .await
    .expect("the C4 finding returns before the next page")
    .expect_err("an enabled trusted-access program is definitive");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error.to_string().contains("C4"));
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(
        requests
            .iter()
            .filter(|request| {
                request.url.path() == "/trusted-access-programs" && request.url.query().is_some()
            })
            .count(),
        0
    );
}

#[tokio::test]
async fn transient_error_on_clean_account_stays_retryable() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /data-retention",
        json_response(429, json!({"__type":"TooManyRequestsException"})),
    );
    let error = verifier
        .verify_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs(&[REGION]),
            &|| {},
        )
        .await
        .expect_err("the account could not be fully read");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Transient
    );
}

#[tokio::test]
async fn doctor_audit_collects_later_findings_after_an_earlier_finding() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_override(
        &fixture,
        "GET /logging/modelinvocations",
        json_response(200, json!({"loggingConfig":{"cloudWatchConfig":{}}})),
    );
    put_override(
        &fixture,
        "GET /data-retention",
        json_response(200, json!({"mode":"inherit"})),
    );
    put_override(
        &fixture,
        "GET /v1/data_retention/storage/anthropic",
        json_response(200, json!({})),
    );
    let audit = audit(&verifier).await;
    assert!(audit.findings.iter().any(|finding| finding.check == "C1"));
    assert!(audit.findings.iter().any(|finding| finding.check == "C2"));
    assert!(audit.findings.iter().any(|finding| finding.check == "C3"));
    assert!(audit.swept_completely);
    assert!(audit.account_id.is_some(), "C0 still ran before C1");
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
    assert!(!super::valid_runtime_selector(
        "arn:aws:bedrock:us-east-2:123:inference-profile/x"
    ));
    assert!(super::valid_runtime_selector(SELECTOR));
}

#[tokio::test]
async fn cloudtrail_history_uses_sigv4_and_reads_every_page() {
    let (verifier, fixture, server) = verifier_with_default_fixture().await;
    let source = BEDROCK;
    let event_name = "PutModelInvocationLoggingConfiguration";
    put_history_responses(
        &fixture,
        REGION,
        event_name,
        vec![
            cloudtrail_response(
                vec![cloudtrail_event(
                    source,
                    event_name,
                    REGION,
                    Some(json!({"loggingConfig":{"s3Config":{"bucketName":"private"}}})),
                    None,
                )],
                Some("page+/2"),
            ),
            cloudtrail_response(
                vec![cloudtrail_event(
                    source,
                    event_name,
                    REGION,
                    Some(json!({"loggingConfig":{"cloudWatchConfig":{}}})),
                    None,
                )],
                None,
            ),
        ],
    );

    let audits = history(&verifier).await.expect("valid history region");
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].findings.len(), 2);
    assert_eq!(audits[0].informational.len(), 0);

    let requests = server.received_requests().await.expect("recorded requests");
    let lookups = requests
        .iter()
        .filter(|request| {
            request
                .headers
                .get("x-amz-target")
                .and_then(|value| value.to_str().ok())
                == Some("com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents")
        })
        .collect::<Vec<_>>();
    let bedrock_lookups = lookups
        .iter()
        .filter(|request| history_request_key(request) == format!("{REGION}:{event_name}"))
        .collect::<Vec<_>>();
    assert_eq!(bedrock_lookups.len(), 2);
    for request in &bedrock_lookups {
        assert_eq!(request.method.as_str(), "POST");
        assert_eq!(request.url.path(), "/");
        assert_eq!(
            request
                .headers
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some("application/x-amz-json-1.1")
        );
        assert!(request
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("/us-east-2/cloudtrail/aws4_request")));
        let body: Value = serde_json::from_slice(&request.body).expect("LookupEvents JSON");
        assert_eq!(body["LookupAttributes"].as_array().map(Vec::len), Some(1));
        assert_eq!(body["LookupAttributes"][0]["AttributeKey"], "EventName");
        assert_eq!(body["LookupAttributes"][0]["AttributeValue"], event_name);
        assert_eq!(body["MaxResults"], 50);
    }
    let second_body: Value =
        serde_json::from_slice(&bedrock_lookups[1].body).expect("second LookupEvents JSON");
    assert_eq!(second_body["NextToken"], "page+/2");
}

#[tokio::test]
async fn redacted_live_cloudtrail_samples_use_the_observed_event_shapes() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let samples = include_str!("../tests/fixtures/cloudtrail-live-samples.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("valid live sample JSON"))
        .collect::<Vec<_>>();
    put_history_events(&fixture, REGION, samples);

    let audits = history(&verifier).await.expect("valid history region");
    assert_eq!(audits[0].findings.len(), 3);
    assert_eq!(audits[0].informational.len(), 2);
    assert!(audits[0].findings.iter().any(|event| {
        event.event_name == "PutEnforcedGuardrailConfiguration"
            && event.timestamp == "1796666931.125"
    }));
    assert!(audits[0].informational.iter().any(|event| {
        event.event_name == "DeleteEnforcedGuardrailConfiguration"
            && event.timestamp == "1796666936.875"
    }));
}

fn organization_writes() -> Vec<Value> {
    let organizations = "organizations.amazonaws.com";
    vec![
        cloudtrail_event(
            organizations,
            "CreatePolicy",
            "us-east-1",
            Some(json!({"type":"BEDROCK_POLICY"})),
            None,
        ),
        cloudtrail_event(
            organizations,
            "UpdatePolicy",
            "us-east-1",
            Some(json!({"policyId":"p-example"})),
            None,
        ),
        cloudtrail_event(
            organizations,
            "AttachPolicy",
            "us-east-1",
            Some(json!({"policyId":"p-example","targetId":"123456789012"})),
            None,
        ),
        cloudtrail_event(
            organizations,
            "MoveAccount",
            "us-east-1",
            Some(json!({"accountId":"123456789012","destinationParentId":"ou-example"})),
            None,
        ),
        cloudtrail_event(
            organizations,
            "EnablePolicyType",
            "us-east-1",
            Some(json!({"policyType":"BEDROCK_POLICY","rootId":"r-example"})),
            None,
        ),
    ]
}

#[tokio::test]
async fn regional_capture_write_history_is_classified_by_check() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let bedrock = BEDROCK;
    let bedrock_events = vec![
        cloudtrail_event(
            bedrock,
            "PutModelInvocationLoggingConfiguration",
            REGION,
            Some(json!({"loggingConfig":{"cloudWatchConfig":{"logGroupName":"private"}}})),
            None,
        ),
        cloudtrail_event(
            bedrock,
            "PutAccountDataRetention",
            REGION,
            Some(json!({"mode":"aws_review"})),
            None,
        ),
        cloudtrail_event(
            bedrock,
            "PutAccountDataRetentionStorage",
            REGION,
            Some(json!({"modelProvider":"openai"})),
            None,
        ),
        cloudtrail_event(
            bedrock,
            "PutOrganizationDataRetentionStorage",
            REGION,
            Some(json!({"modelProvider":"openai"})),
            None,
        ),
        cloudtrail_event(
            bedrock,
            "UpdateProject",
            REGION,
            Some(
                json!({"projectIdentifier":"default","dataRetention":{"mode":"provider_data_share"}}),
            ),
            None,
        ),
        cloudtrail_event(
            bedrock,
            "PutEnforcedGuardrailConfiguration",
            REGION,
            Some(
                json!({"guardrailInferenceConfig":{"guardrailIdentifier":"g-example","guardrailVersion":"1"}}),
            ),
            None,
        ),
    ];
    put_history_events(&fixture, REGION, bedrock_events);
    put_history_events(&fixture, "us-east-1", organization_writes());

    let audits = history(&verifier).await.expect("valid history region");
    let finding_names = audits[0]
        .findings
        .iter()
        .map(|finding| finding.event_name.as_str())
        .collect::<HashSet<_>>();
    assert_eq!(
        finding_names,
        HashSet::from([
            "PutModelInvocationLoggingConfiguration",
            "PutAccountDataRetention",
            "PutAccountDataRetentionStorage",
            "PutOrganizationDataRetentionStorage",
            "UpdateProject",
            "PutEnforcedGuardrailConfiguration",
        ])
    );
    assert_eq!(audits[0].findings.len(), 6);
    assert_eq!(audits[0].informational.len(), 0);

    let organization_names = audits
        .organization_events
        .iter()
        .map(|event| event.event_name.as_str())
        .collect::<HashSet<_>>();
    assert_eq!(
        organization_names,
        HashSet::from([
            "CreatePolicy",
            "UpdatePolicy",
            "AttachPolicy",
            "MoveAccount",
            "EnablePolicyType",
        ])
    );
    assert_eq!(audits.organization_events.len(), 5);
    assert!(audits
        .organization_events
        .iter()
        .all(|event| event.check == "C7"));
    assert!(audits.informational.iter().any(|message| {
        message.contains("C7 Organizations history") && message.contains("not a complete record")
    }));
}

#[tokio::test]
async fn runtime_denial_does_not_wait_for_a_stalled_body() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut request = [0; 4096];
        assert!(socket.read(&mut request).await.expect("request") > 0);
        socket
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\n")
            .await
            .expect("headers");
        std::future::pending::<()>().await;
    });
    let verifier = BedrockVerifier::with_client_and_endpoints(
        Client::new(),
        Endpoints {
            bedrock: Some(format!("http://{address}")),
            bedrock_runtime: None,
            sts: None,
            organizations: None,
            cloudtrail: None,
        },
    )
    .for_runtime();
    let refused = tokio::time::timeout(
        Duration::from_secs(1),
        verifier.verify_capture_settings_with_retention_modes(
            &credentials(),
            REGION,
            &["none"],
            &|| {},
        ),
    )
    .await;
    server.abort();
    let error = refused
        .expect("act on the status before the body arrives")
        .expect_err("refused");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
}

#[tokio::test]
async fn cloudtrail_denial_headers_remain_definitive_when_body_exceeds_history_deadline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local response server");
    let address = listener.local_addr().expect("local response address");
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut stream, _) = listener.accept().await.expect("accept AWS request");
        let mut request = [0_u8; 4096];
        assert!(stream.read(&mut request).await.expect("read AWS request") > 0);

        let body = br#"{"__type":"AccessDeniedException","message":"denied"}"#;
        let headers = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(headers.as_bytes())
            .await
            .expect("write denial headers");
        stream.flush().await.expect("flush denial headers");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _body_write = stream.write_all(body).await;
    });

    let client = Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .expect("test HTTP client");
    let verifier = BedrockVerifier::with_client_and_endpoints(
        client,
        Endpoints {
            bedrock: None,
            bedrock_runtime: None,
            sts: None,
            organizations: None,
            cloudtrail: Some(format!("http://{address}")),
        },
    );
    let now = UNIX_EPOCH + Duration::from_hours(500_000);
    let error = verifier
        .verify_since_at_with_limits(
            &credentials(),
            REGION,
            super::history::HistoryPollOptions {
                anchor: Some(now - Duration::from_hours(1)),
                now,
                limits: super::history::HistoryBudgetLimits {
                    deadline: Duration::from_millis(250),
                    max_requests: 1,
                },
                allowed_retention_modes: &["none"],
                on_incomplete: &|| {},
            },
        )
        .await
        .expect_err("an HTTP 403 must remain definitive after its body stalls");
    server.await.expect("raw response server task");

    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive,
        "{error}"
    );
    assert!(
        error.to_string().contains("AccessDeniedException"),
        "{error}"
    );
}

#[tokio::test]
async fn failed_cloudtrail_events_are_ignored() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let source = BEDROCK;
    put_history_responses(
        &fixture,
        REGION,
        "PutModelInvocationLoggingConfiguration",
        vec![cloudtrail_response(
            vec![cloudtrail_event(
                source,
                "PutModelInvocationLoggingConfiguration",
                REGION,
                Some(json!({"loggingConfig":{"s3Config":{}}})),
                Some("AccessDeniedException"),
            )],
            None,
        )],
    );
    let audits = history(&verifier).await.expect("valid history region");
    assert!(audits[0].passed());
    assert_eq!(audits[0].findings.len(), 0);
    assert_eq!(audits[0].informational.len(), 0);
}

#[tokio::test]
async fn delete_only_history_is_informational_and_passes() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let organizations = "organizations.amazonaws.com";
    let bedrock_events: Vec<_> = [
        "DeleteModelInvocationLoggingConfiguration",
        "DeleteAccountDataRetentionStorage",
        "DeleteEnforcedGuardrailConfiguration",
    ]
    .into_iter()
    .map(|name| bedrock_event(name, None))
    .collect();
    let organization_events: Vec<_> = ["DetachPolicy", "DeletePolicy", "DisablePolicyType"]
        .into_iter()
        .map(|name| cloudtrail_event(organizations, name, "us-east-1", None, None))
        .collect();
    put_history_events(&fixture, REGION, bedrock_events);
    put_history_events(&fixture, "us-east-1", organization_events);

    let audits = history(&verifier).await.expect("valid history region");
    assert!(audits[0].passed());
    assert_eq!(audits[0].findings.len(), 0);
    let informational_names = audits[0]
        .informational
        .iter()
        .map(|event| event.event_name.as_str())
        .collect::<HashSet<_>>();
    assert_eq!(
        informational_names,
        HashSet::from([
            "DeleteModelInvocationLoggingConfiguration",
            "DeleteAccountDataRetentionStorage",
            "DeleteEnforcedGuardrailConfiguration",
        ])
    );
    assert_eq!(audits[0].informational.len(), 3);
    let organization_names = audits
        .organization_events
        .iter()
        .map(|event| event.event_name.as_str())
        .collect::<HashSet<_>>();
    assert_eq!(
        organization_names,
        HashSet::from(["DetachPolicy", "DeletePolicy", "DisablePolicyType"])
    );
    assert_eq!(audits.organization_events.len(), 3);
    assert!(audits
        .organization_events
        .iter()
        .all(|event| event.check == "C7"));
}

#[tokio::test]
async fn recognized_disable_parameters_are_informational() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let source = BEDROCK;
    let events = vec![
        cloudtrail_event(
            source,
            "PutModelInvocationLoggingConfiguration",
            REGION,
            Some(json!({"loggingConfig":{"s3Config":null,"cloudWatchConfig":null}})),
            None,
        ),
        cloudtrail_event(
            source,
            "PutAccountDataRetention",
            REGION,
            Some(json!({"mode":"none"})),
            None,
        ),
        cloudtrail_event(
            source,
            "UpdateProject",
            REGION,
            Some(json!({"projectIdentifier":"default","dataRetention":{"mode":"inherit"}})),
            None,
        ),
        cloudtrail_event(
            source,
            "DeleteEnforcedGuardrailConfiguration",
            REGION,
            Some(json!({"configId":"configured"})),
            None,
        ),
    ];
    put_history_events(&fixture, REGION, events);
    let audits = history(&verifier).await.expect("valid history region");
    assert!(audits[0].passed());
    assert_eq!(audits[0].informational.len(), 4);
}

#[tokio::test]
async fn unknown_logging_destination_fields_fail_closed() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_events(
        &fixture,
        REGION,
        [cloudtrail_event(
            BEDROCK,
            "PutModelInvocationLoggingConfiguration",
            REGION,
            Some(json!({"loggingConfig":{"futureDestination":{"name":"sink"}}})),
            None,
        )],
    );
    let audits = history(&verifier).await.expect("valid history region");
    assert_eq!(audits[0].findings.len(), 1);
    assert_eq!(audits[0].findings[0].check, "C1");
    assert_eq!(
        audits[0].findings[0].event_name,
        "PutModelInvocationLoggingConfiguration"
    );
    assert_eq!(audits[0].findings[0].region, REGION);
    assert_eq!(audits[0].informational.len(), 0);
}

#[tokio::test]
async fn project_identifier_handles_ids_arns_and_malformed_default_updates() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_events(
        &fixture,
        REGION,
        [
            cloudtrail_event(
                BEDROCK,
                "UpdateProject",
                REGION,
                Some(json!({
                    "projectIdentifier":"named-project",
                    "dataRetention":{"mode":"provider_data_share"}
                })),
                None,
            ),
            cloudtrail_event(
                BEDROCK,
                "UpdateProject",
                REGION,
                Some(json!({
                    "projectIdentifier":"arn:aws:bedrock:us-east-2:123456789012:project/other",
                    "dataRetention":{"mode":"provider_data_share"}
                })),
                None,
            ),
            cloudtrail_event(
                BEDROCK,
                "UpdateProject",
                REGION,
                Some(json!({
                    "projectIdentifier":"arn:aws:bedrock:us-east-2:123456789012:project/default",
                    "dataRetention":{"mode":"provider_data_share"}
                })),
                None,
            ),
            cloudtrail_event(
                BEDROCK,
                "UpdateProject",
                REGION,
                Some(json!({"projectIdentifier":"default"})),
                None,
            ),
            cloudtrail_event(
                BEDROCK,
                "UpdateProject",
                REGION,
                Some(json!({"dataRetention":{"mode":"inherit"}})),
                None,
            ),
        ],
    );
    let audits = history(&verifier).await.expect("valid history region");
    assert_eq!(audits[0].findings.len(), 3);
    assert!(audits[0]
        .findings
        .iter()
        .all(|event| event.event_name == "UpdateProject"));
    assert_eq!(audits[0].informational.len(), 0);
}

#[tokio::test]
async fn organizations_policy_events_are_informational_for_any_policy_type() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_events(
        &fixture,
        "us-east-1",
        [
            cloudtrail_event(
                "organizations.amazonaws.com",
                "CreatePolicy",
                "us-east-1",
                Some(json!({"type":"SERVICE_CONTROL_POLICY"})),
                None,
            ),
            cloudtrail_event(
                "organizations.amazonaws.com",
                "CreatePolicy",
                "us-east-1",
                Some(json!({"type":"FUTURE_POLICY_TYPE"})),
                None,
            ),
            cloudtrail_event(
                "organizations.amazonaws.com",
                "CreatePolicy",
                "us-east-1",
                Some(json!({"Type":"BEDROCK_POLICY"})),
                None,
            ),
            cloudtrail_event(
                "organizations.amazonaws.com",
                "CreatePolicy",
                "us-east-1",
                Some(json!({"name":"missing-type"})),
                None,
            ),
        ],
    );
    let audits = history(&verifier).await.expect("valid history region");
    assert_eq!(audits[0].findings, Vec::new());
    assert_eq!(audits.organization_events.len(), 4);
    assert!(audits
        .organization_events
        .iter()
        .all(|event| event.check == "C7" && event.event_name == "CreatePolicy"));
    assert!(audits.informational.iter().any(|message| {
        message.contains("C7 Organizations history") && message.contains("not a complete record")
    }));
    assert!(audits[0].passed());
}

#[tokio::test]
async fn malformed_error_code_and_string_lookup_time_fail_closed() {
    for malformed_lookup_time in [false, true] {
        let (verifier, fixture, _server) = verifier_with_default_fixture().await;
        let mut event = cloudtrail_event(
            BEDROCK,
            "PutModelInvocationLoggingConfiguration",
            REGION,
            Some(json!({"loggingConfig":{"s3Config":{}}})),
            None,
        );
        if malformed_lookup_time {
            event["EventTime"] = json!("2026-12-07T15:05:05Z");
        } else {
            let mut detail: Value = serde_json::from_str(
                event["CloudTrailEvent"]
                    .as_str()
                    .expect("CloudTrailEvent is JSON text"),
            )
            .expect("CloudTrailEvent JSON");
            detail["errorCode"] = json!(42);
            event["CloudTrailEvent"] = json!(detail.to_string());
        }
        put_history_responses(
            &fixture,
            REGION,
            "PutModelInvocationLoggingConfiguration",
            vec![cloudtrail_response(vec![event], None)],
        );
        let audits = history(&verifier)
            .await
            .expect("history errors are represented in the audit");
        assert_eq!(audits[0].read_errors.len(), 1);
        assert_eq!(
            audits[0].read_errors[0].kind,
            VerificationFailureKind::Definitive
        );
    }
}

#[tokio::test]
async fn cloudtrail_queries_use_only_closed_event_names() {
    let (verifier, _fixture, server) = verifier_with_default_fixture().await;
    let audits = history(&verifier).await.expect("valid history region");
    assert!(audits[0].passed());
    let requests = server.received_requests().await.expect("recorded requests");
    let lookups = requests.iter().filter(|request| {
        request
            .headers
            .get("x-amz-target")
            .and_then(|value| value.to_str().ok())
            == Some("com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents")
    });
    let event_names = lookups
        .map(|request| {
            let body: Value = serde_json::from_slice(&request.body).expect("lookup request JSON");
            assert_eq!(body["LookupAttributes"].as_array().map(Vec::len), Some(1));
            assert_eq!(body["LookupAttributes"][0]["AttributeKey"], "EventName");
            body["LookupAttributes"][0]["AttributeValue"]
                .as_str()
                .expect("event name lookup")
                .to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(event_names.len(), audits.lookup_count);
    assert_eq!(event_names.len(), 9 + 9);
    let distinct_event_names = event_names
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>();
    assert_eq!(distinct_event_names.len(), 18);
    assert!(distinct_event_names.contains("MoveAccount"));
    assert!(distinct_event_names.contains("PutOrganizationDataRetentionStorage"));
    assert!(event_names
        .iter()
        .all(|name| !name.starts_with("Get") && !name.starts_with("List")));
    assert!(requests
        .iter()
        .any(|request| { history_request_key(request) == "us-east-1:CreatePolicy" }));
    assert!(!requests
        .iter()
        .any(|request| { history_request_key(request) == "eu-west-1:CreatePolicy" }));
    for event_name in [
        "PutModelInvocationLoggingConfiguration",
        "PutAccountDataRetention",
        "PutAccountDataRetentionStorage",
        "DeleteAccountDataRetentionStorage",
        "PutOrganizationDataRetentionStorage",
        "UpdateProject",
        "PutEnforcedGuardrailConfiguration",
        "DeleteEnforcedGuardrailConfiguration",
    ] {
        assert!(!requests
            .iter()
            .any(|request| { history_request_key(request) == format!("eu-west-1:{event_name}") }));
    }
}

#[tokio::test]
async fn organization_retention_storage_is_scoped_to_its_event_region() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_events(
        &fixture,
        "eu-west-1",
        [cloudtrail_event(
            BEDROCK,
            "PutOrganizationDataRetentionStorage",
            "eu-west-1",
            Some(json!({"modelProvider":"openai"})),
            None,
        )],
    );

    let audits = verifier
        .audit_history(
            &credentials(),
            &[REGION.to_owned(), "eu-west-1".to_owned()],
            &["none"],
        )
        .await
        .expect("regional history reads complete");
    assert!(audits[0]
        .findings
        .iter()
        .all(|event| event.event_name != "PutOrganizationDataRetentionStorage"));
    assert!(audits[1]
        .findings
        .iter()
        .any(|event| event.event_name == "PutOrganizationDataRetentionStorage"));
}

#[tokio::test]
async fn history_doctor_keeps_findings_and_gate_stops_after_a_finding() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_events(
        &fixture,
        REGION,
        [cloudtrail_event(
            BEDROCK,
            "PutModelInvocationLoggingConfiguration",
            REGION,
            Some(json!({"loggingConfig":{"s3Config":{}}})),
            None,
        )],
    );
    let limits = super::history::HistoryBudgetLimits {
        deadline: Duration::from_secs(5),
        max_requests: 4,
    };

    let report = verifier
        .audit_history_with_limits(&credentials(), &[REGION.to_owned()], limits, &["none"])
        .await
        .expect("an exhausted audit returns collected results");
    assert!(report.audits[0]
        .findings
        .iter()
        .any(|event| event.event_name == "PutModelInvocationLoggingConfiguration"));
    assert!(report.audits[0].read_errors.iter().any(|error| {
        error.kind == VerificationFailureKind::Transient && error.message.contains("budget")
    }));

    let poll_limits = super::history::HistoryBudgetLimits {
        deadline: Duration::from_secs(5),
        max_requests: 4,
    };
    let now = UNIX_EPOCH + Duration::from_hours(500_000);
    let error = verifier
        .verify_since_at_with_limits(
            &credentials(),
            REGION,
            super::history::HistoryPollOptions {
                anchor: Some(now - Duration::from_hours(1)),
                now,
                limits: poll_limits,
                allowed_retention_modes: &["none"],
                on_incomplete: &|| {},
            },
        )
        .await
        .expect_err("a finding remains definitive when the poll budget is also exhausted");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error
        .to_string()
        .contains("PutModelInvocationLoggingConfiguration"));
    assert!(!error.to_string().contains("budget"));
}

#[tokio::test]
async fn runtime_boot_history_catches_a_finding_from_two_days_earlier() {
    let (verifier, fixture, server) = verifier_with_default_fixture().await;
    let now = SystemTime::now();
    let event_time = now
        .checked_sub(Duration::from_hours(48))
        .expect("two-day-old event")
        .duration_since(UNIX_EPOCH)
        .expect("event after Unix epoch")
        .as_secs_f64();
    let mut event = bedrock_event(
        "PutModelInvocationLoggingConfiguration",
        Some(json!({"loggingConfig":{"s3Config":{}}})),
    );
    event["EventTime"] = json!(event_time);
    put_history_events(&fixture, REGION, [event]);

    let error = verifier
        .verify_since_at_with_binding_inputs(
            &credentials(),
            REGION,
            None,
            now,
            &binding_inputs(&[REGION]),
            &|| {},
        )
        .await
        .expect_err("the boot history scan includes the two-day-old event");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(
        error
            .to_string()
            .contains("PutModelInvocationLoggingConfiguration"),
        "{error:#}"
    );
    let requests = server.received_requests().await.expect("recorded requests");
    let request = requests
        .iter()
        .find(|request| request_target(request) == Some(CLOUDTRAIL_TARGET))
        .expect("CloudTrail request");
    let body: Value = serde_json::from_slice(&request.body).expect("LookupEvents request JSON");
    assert!(
        body["StartTime"].as_f64().expect("start time") <= event_time,
        "boot history starts before the two-day-old event"
    );
}

#[tokio::test]
async fn trusted_access_account_enrollment_history_classifies_enable_and_disable() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_events(
        &fixture,
        REGION,
        [bedrock_event(
            "PutTrustedAccessProgramAccountEnrollment",
            Some(json!({"optIn":"enabled"})),
        )],
    );
    let enabled = history(&verifier)
        .await
        .expect("enabled enrollment history");
    assert!(enabled[0].findings.iter().any(|event| event.check == "C4"
        && event.event_name == "PutTrustedAccessProgramAccountEnrollment"));

    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_events(
        &fixture,
        REGION,
        [bedrock_event(
            "PutTrustedAccessProgramAccountEnrollment",
            Some(json!({"optIn":"disabled"})),
        )],
    );
    let disabled = history(&verifier)
        .await
        .expect("disabled enrollment history");
    assert!(disabled[0].passed());
    assert!(disabled[0]
        .informational
        .iter()
        .any(|event| event.event_name == "PutTrustedAccessProgramAccountEnrollment"));
}

#[tokio::test]
async fn verify_since_stops_after_a_definitive_read_error_before_the_next_lookup() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_responses(
        &fixture,
        REGION,
        "PutModelInvocationLoggingConfiguration",
        vec![json_response(403, json!({"message":"denied"}))],
    );
    put_history_responses(
        &fixture,
        REGION,
        "PutAccountDataRetention",
        vec![ResponseTemplate::new(200)
            .set_delay(Duration::from_secs(5))
            .set_body_json(json!({"Events":[]}))],
    );

    let error = tokio::time::timeout(
        Duration::from_secs(1),
        verifier.verify_since_at_with_binding_inputs(
            &credentials(),
            REGION,
            Some(SystemTime::now() - Duration::from_hours(2)),
            SystemTime::now(),
            &binding_inputs(&[REGION]),
            &|| {},
        ),
    )
    .await
    .expect("a definitive CloudTrail read error returns before the next lookup")
    .expect_err("a denied history read is definitive");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );

    let fixture = fixture.lock().expect("fixture lock");
    assert_eq!(
        fixture
            .history_calls
            .get(&format!("{REGION}:PutModelInvocationLoggingConfiguration")),
        Some(&1)
    );
    assert!(
        !fixture
            .history_calls
            .contains_key(&format!("{REGION}:PutAccountDataRetention")),
        "the later delayed CloudTrail endpoint must not receive a request"
    );
}

#[tokio::test]
async fn verify_since_stops_after_a_finding_without_reading_the_next_page() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let anchor = SystemTime::now() - Duration::from_hours(2);
    let finding = cloudtrail_event(
        BEDROCK,
        "PutModelInvocationLoggingConfiguration",
        REGION,
        Some(json!({"loggingConfig":{"s3Config":{}}})),
        None,
    );
    put_history_responses(
        &fixture,
        REGION,
        "PutModelInvocationLoggingConfiguration",
        vec![
            cloudtrail_response(vec![finding], Some("page-2")),
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(3))
                .set_body_json(json!({"Events":[]})),
        ],
    );

    let error = tokio::time::timeout(
        Duration::from_millis(250),
        verifier.verify_since_at_with_binding_inputs(
            &credentials(),
            REGION,
            Some(anchor),
            SystemTime::now(),
            &binding_inputs(&[REGION]),
            &|| {},
        ),
    )
    .await
    .expect("the CloudTrail finding returns before the next page")
    .expect_err("a logging change is definitive");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    let fixture = fixture.lock().expect("fixture lock");
    assert_eq!(
        fixture
            .history_calls
            .get(&format!("{REGION}:PutModelInvocationLoggingConfiguration")),
        Some(&1)
    );
    assert!(!fixture
        .history_calls
        .contains_key(&format!("{REGION}:PutAccountDataRetention")));
}

#[tokio::test]
async fn clean_history_poll_budget_exhaustion_is_transient() {
    let (verifier, _fixture, _server) = verifier_with_default_fixture().await;
    let limits = super::history::HistoryBudgetLimits {
        deadline: Duration::from_secs(5),
        max_requests: 2,
    };
    let now = UNIX_EPOCH + Duration::from_hours(500_000);
    let error = verifier
        .verify_since_at_with_limits(
            &credentials(),
            REGION,
            super::history::HistoryPollOptions {
                anchor: Some(now - Duration::from_hours(1)),
                now,
                limits,
                allowed_retention_modes: &["none"],
                on_incomplete: &|| {},
            },
        )
        .await
        .expect_err("a clean poll that cannot finish is incomplete");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Transient
    );
}

#[test]
fn per_event_page_cap_is_bounded() {
    assert_eq!(super::history::MAX_PAGES, 20);
}

#[tokio::test]
async fn unrelated_event_source_is_skipped_and_pagination_continues() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let unrelated = json!({
        "EventName":"PutModelInvocationLoggingConfiguration",
        "EventSource":"iam.amazonaws.com"
    });
    let finding = cloudtrail_event(
        BEDROCK,
        "PutModelInvocationLoggingConfiguration",
        REGION,
        Some(json!({"loggingConfig":{"s3Config":{}}})),
        None,
    );
    put_history_responses(
        &fixture,
        REGION,
        "PutModelInvocationLoggingConfiguration",
        vec![
            cloudtrail_response(vec![unrelated], Some("page-2")),
            cloudtrail_response(vec![finding], None),
        ],
    );

    let audits = history(&verifier)
        .await
        .expect("an unrelated service event is skipped");
    assert!(audits[0]
        .findings
        .iter()
        .any(|event| event.event_name == "PutModelInvocationLoggingConfiguration"));
    assert_eq!(audits[0].read_errors, Vec::new());
    assert_eq!(
        fixture
            .lock()
            .expect("fixture lock")
            .history_calls
            .get(&format!("{REGION}:PutModelInvocationLoggingConfiguration")),
        Some(&2)
    );
}

#[tokio::test]
async fn cloudtrail_access_denial_is_definitive_and_names_the_permission() {
    for (status, code) in [
        (400, "AccessDeniedException"),
        (400, "UnrecognizedClientException"),
        (403, "UnrecognizedClientException"),
        (403, "ExpiredTokenException"),
    ] {
        let (verifier, fixture, _server) = verifier_with_default_fixture().await;
        let response = ResponseTemplate::new(status)
            .insert_header("x-amzn-errortype", code)
            .set_body_json(json!({"__type":code,"message":"denied"}));
        put_history_responses(
            &fixture,
            REGION,
            "PutModelInvocationLoggingConfiguration",
            vec![response],
        );
        let audits = history(&verifier)
            .await
            .expect("history API errors are returned in the audit");
        let read_error = &audits[0].read_errors[0];
        assert_eq!(read_error.kind, VerificationFailureKind::Definitive);
        assert!(read_error.fix.contains("cloudtrail:LookupEvents"));
        if code == "AccessDeniedException" {
            assert!(read_error.fix.contains("Grant cloudtrail:LookupEvents"));
        } else {
            assert!(read_error.fix.contains("credentials"), "{read_error:?}");
            assert!(!read_error.fix.contains("Grant"), "{read_error:?}");
        }
        let verify_error = poll(&verifier)
            .await
            .expect_err("the gate cannot pass a denied history read");
        assert_eq!(
            classify_verification_error(&verify_error),
            VerificationFailureKind::Definitive
        );
        assert!(verify_error.to_string().contains("cloudtrail:LookupEvents"));
    }
}

#[tokio::test]
async fn unavailable_organizations_history_is_informational() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_responses(
        &fixture,
        "us-east-1",
        "AttachPolicy",
        vec![ResponseTemplate::new(400)
            .insert_header("x-amzn-errortype", "AccessDeniedException")
            .set_body_json(json!({"__type":"AccessDeniedException","message":"denied"}))],
    );
    let audits = history(&verifier)
        .await
        .expect("C7 history read failures are informational");

    assert!(audits[0].passed());
    assert_eq!(audits[0].read_errors, Vec::new());
    assert!(audits.informational.iter().any(|message| {
        message.contains("C7 Organizations history lookup was unavailable")
            && message.contains("incomplete")
    }));
}

#[tokio::test]
async fn cloudtrail_throttling_retries_after_backoff_then_succeeds() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let event_name = "PutModelInvocationLoggingConfiguration";
    let throttled = ResponseTemplate::new(400)
        .insert_header("x-amzn-errortype", "ThrottlingException")
        .set_body_json(json!({"__type":"ThrottlingException"}));
    put_history_responses(
        &fixture,
        REGION,
        event_name,
        vec![throttled, cloudtrail_response(Vec::new(), None)],
    );
    let audits = history(&verifier).await.expect("valid history region");
    assert!(audits[0].passed(), "history audit failed: {:?}", audits[0]);
    let fixture = fixture.lock().expect("fixture lock");
    let key = format!("{REGION}:{event_name}");
    assert_eq!(fixture.history_calls.get(&key), Some(&2));
    let calls = fixture
        .history_call_times
        .get(&key)
        .expect("recorded CloudTrail retry attempts");
    assert_eq!(calls.len(), 2);
    assert!(
        calls[1].duration_since(calls[0]) >= Duration::from_secs(1),
        "the CloudTrail retry must wait at least one second after throttling"
    );
}

/// A throttled lookup is reported before its retry, even when the retry then
/// succeeds, so the poll that met it cannot stand as fresh evidence.
#[tokio::test]
async fn a_throttled_lookup_is_reported_even_when_its_retry_succeeds() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_responses(
        &fixture,
        REGION,
        "PutModelInvocationLoggingConfiguration",
        vec![
            ResponseTemplate::new(400)
                .insert_header("x-amzn-errortype", "ThrottlingException")
                .set_body_json(json!({"__type":"ThrottlingException"})),
            cloudtrail_response(Vec::new(), None),
        ],
    );
    let reported = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&reported);
    verifier
        .verify_since_at_with_binding_inputs(
            &credentials(),
            REGION,
            Some(SystemTime::now() - Duration::from_secs(60)),
            SystemTime::now(),
            &binding_inputs(&[REGION]),
            &move || {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            },
        )
        .await
        .expect("the retry completes the lookup");
    assert_eq!(reported.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn recovered_throttles_each_advance_the_verification_cutoff() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    for event in [
        "PutModelInvocationLoggingConfiguration",
        "PutAccountDataRetention",
    ] {
        put_history_responses(
            &fixture,
            REGION,
            event,
            vec![
                ResponseTemplate::new(400).set_body_json(json!({"__type":"ThrottlingException"})),
                cloudtrail_response(Vec::new(), None),
            ],
        );
    }
    // A fast check can run between two throttles in one successful poll.
    let reports = std::sync::atomic::AtomicUsize::new(0);
    verifier
        .verify_since_at_with_binding_inputs(
            &credentials(),
            REGION,
            Some(SystemTime::now() - Duration::from_secs(60)),
            SystemTime::now(),
            &binding_inputs(&[REGION]),
            &|| {
                reports.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            },
        )
        .await
        .expect("both retries recover");
    assert_eq!(reports.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn cloudtrail_denial_under_a_throttling_code_is_not_retried() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let event_name = "PutModelInvocationLoggingConfiguration";
    let denied = ResponseTemplate::new(400)
        .insert_header("x-amzn-errortype", "ThrottlingException")
        .set_body_json(json!({"__type":"AccessDeniedException"}));
    put_history_responses(
        &fixture,
        REGION,
        event_name,
        vec![denied, cloudtrail_response(Vec::new(), None)],
    );
    let audits = history(&verifier).await.expect("valid history region");
    let error = &audits[0].read_errors[0];
    assert_eq!(error.kind, VerificationFailureKind::Definitive);
    assert!(error.message.contains("AccessDeniedException"), "{error:?}");
    assert!(!error.message.contains("ThrottlingException"), "{error:?}");
    let fixture = fixture.lock().expect("fixture lock");
    assert_eq!(
        fixture.history_calls.get(&format!("{REGION}:{event_name}")),
        Some(&1)
    );
}

#[tokio::test]
async fn cloudtrail_server_errors_are_transient() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_responses(
        &fixture,
        REGION,
        "PutModelInvocationLoggingConfiguration",
        vec![json_response(503, json!({"message":"service unavailable"}))],
    );
    let audits = history(&verifier)
        .await
        .expect("history API errors are returned in the audit");
    assert_eq!(
        audits[0].read_errors[0].kind,
        VerificationFailureKind::Transient
    );
    let error = poll(&verifier)
        .await
        .expect_err("a server error cannot pass verification");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Transient
    );
}

#[tokio::test]
async fn malformed_cloudtrail_event_fails_closed() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let source = BEDROCK;
    let mut malformed = cloudtrail_event(
        source,
        "PutModelInvocationLoggingConfiguration",
        REGION,
        None,
        None,
    );
    malformed["CloudTrailEvent"] = json!("not-json");
    put_history_responses(
        &fixture,
        REGION,
        "PutModelInvocationLoggingConfiguration",
        vec![cloudtrail_response(vec![malformed], None)],
    );
    let audits = history(&verifier)
        .await
        .expect("history API errors are returned in the audit");
    assert!(
        !audits[0].read_errors.is_empty(),
        "a malformed recognized event must not be ignored"
    );
    assert!(!audits[0].read_errors[0]
        .fix
        .to_lowercase()
        .contains("grant"));
    assert_eq!(
        audits[0].read_errors[0].kind,
        VerificationFailureKind::Definitive
    );
    let error = poll(&verifier)
        .await
        .expect_err("a malformed event cannot pass verification");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
}

#[tokio::test]
async fn cloudtrail_event_source_falls_back_to_embedded_event_when_outer_source_is_missing() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let source = BEDROCK;
    let event_name = "PutModelInvocationLoggingConfiguration";
    let mut event = cloudtrail_event(
        source,
        event_name,
        REGION,
        Some(json!({"loggingConfig":{"cloudWatchConfig":{}}})),
        None,
    );
    event
        .as_object_mut()
        .expect("CloudTrail event object")
        .remove("EventSource");
    put_history_responses(
        &fixture,
        REGION,
        event_name,
        vec![cloudtrail_response(vec![event], None)],
    );

    let audits = history(&verifier)
        .await
        .expect("history API errors are returned in the audit");
    assert!(audits[0]
        .findings
        .iter()
        .any(|finding| finding.event_name == event_name));
}

#[tokio::test]
async fn cloudtrail_event_without_a_string_source_is_malformed() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let event_name = "PutModelInvocationLoggingConfiguration";
    let mut event = bedrock_event(event_name, None);
    event
        .as_object_mut()
        .expect("CloudTrail event object")
        .remove("EventSource");
    let mut detail: Value = serde_json::from_str(
        event["CloudTrailEvent"]
            .as_str()
            .expect("CloudTrailEvent is JSON text"),
    )
    .expect("CloudTrailEvent JSON");
    detail
        .as_object_mut()
        .expect("CloudTrailEvent object")
        .remove("eventSource");
    event["CloudTrailEvent"] = json!(detail.to_string());
    put_history_responses(
        &fixture,
        REGION,
        event_name,
        vec![cloudtrail_response(vec![event], None)],
    );

    let audits = history(&verifier)
        .await
        .expect("history API errors are returned in the audit");
    assert!(audits[0]
        .read_errors
        .iter()
        .any(|error| error.kind == VerificationFailureKind::Definitive));
}

#[tokio::test]
async fn cloudtrail_page_preserves_events_before_a_malformed_event() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let source = BEDROCK;
    let event_name = "PutModelInvocationLoggingConfiguration";
    let finding = cloudtrail_event(
        source,
        event_name,
        REGION,
        Some(json!({"loggingConfig":{"s3Config":{}}})),
        None,
    );
    let mut malformed = cloudtrail_event(
        source,
        event_name,
        REGION,
        Some(json!({"loggingConfig":{"s3Config":{}}})),
        None,
    );
    malformed["CloudTrailEvent"] = json!("not-json");
    put_history_responses(
        &fixture,
        REGION,
        event_name,
        vec![cloudtrail_response(vec![finding, malformed], None)],
    );

    let error = poll(&verifier)
        .await
        .expect_err("the finding remains definitive when a later event is malformed");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error
        .to_string()
        .contains("C1 PutModelInvocationLoggingConfiguration"));
    assert!(error.to_string().contains("malformed response"));
}

#[tokio::test]
async fn cloudtrail_page_preserves_events_after_a_malformed_event() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let source = BEDROCK;
    let event_name = "PutModelInvocationLoggingConfiguration";
    let mut malformed = bedrock_event(event_name, None);
    malformed["CloudTrailEvent"] = json!("not-json");
    let finding = cloudtrail_event(
        source,
        event_name,
        REGION,
        Some(json!({"loggingConfig":{"s3Config":{}}})),
        None,
    );
    put_history_responses(
        &fixture,
        REGION,
        event_name,
        vec![cloudtrail_response(vec![malformed, finding], None)],
    );

    let audits = history(&verifier)
        .await
        .expect("history API errors are returned in the audit");
    assert!(audits[0]
        .findings
        .iter()
        .any(|finding| finding.event_name == event_name));
    assert!(audits[0]
        .read_errors
        .iter()
        .any(|error| error.message.contains("malformed response")));

    let error = poll(&verifier)
        .await
        .expect_err("the finding remains definitive when an earlier event is malformed");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error
        .to_string()
        .contains("C1 PutModelInvocationLoggingConfiguration"));
    assert!(error.to_string().contains("malformed response"));
}

#[tokio::test]
async fn cloudtrail_page_preserves_findings_with_an_invalid_next_token() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let source = BEDROCK;
    let event_name = "PutModelInvocationLoggingConfiguration";
    let finding = cloudtrail_event(
        source,
        event_name,
        REGION,
        Some(json!({"loggingConfig":{"s3Config":{}}})),
        None,
    );
    put_history_responses(
        &fixture,
        REGION,
        event_name,
        vec![ResponseTemplate::new(200).set_body_json(json!({
            "Events":[finding],
            "NextToken":17,
        }))],
    );

    let audits = history(&verifier)
        .await
        .expect("history API errors are returned in the audit");
    assert!(audits[0]
        .findings
        .iter()
        .any(|finding| finding.event_name == event_name));
    assert!(audits[0]
        .read_errors
        .iter()
        .any(|error| error.message.contains("malformed response")));

    let error = poll(&verifier)
        .await
        .expect_err("the finding remains definitive with an invalid NextToken");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error
        .to_string()
        .contains("C1 PutModelInvocationLoggingConfiguration"));
    assert!(error.to_string().contains("malformed response"));
}

#[tokio::test]
async fn history_events_follow_supplied_regions_and_organizations_scope() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let bedrock = BEDROCK;
    put_history_responses(
        &fixture,
        REGION,
        "PutAccountDataRetention",
        vec![cloudtrail_response(
            vec![cloudtrail_event(
                bedrock,
                "PutAccountDataRetention",
                REGION,
                Some(json!({"mode":"aws_review"})),
                None,
            )],
            None,
        )],
    );
    put_history_responses(
        &fixture,
        "eu-west-1",
        "PutModelInvocationLoggingConfiguration",
        vec![cloudtrail_response(
            vec![cloudtrail_event(
                bedrock,
                "PutModelInvocationLoggingConfiguration",
                "eu-west-1",
                Some(json!({"loggingConfig":{"s3Config":{}}})),
                None,
            )],
            None,
        )],
    );
    put_history_events(
        &fixture,
        "us-east-1",
        [cloudtrail_event(
            "organizations.amazonaws.com",
            "AttachPolicy",
            "us-east-1",
            Some(json!({"policyId":"p-example"})),
            None,
        )],
    );
    let audits = verifier
        .audit_history(
            &credentials(),
            &[REGION.to_owned(), "eu-west-1".to_owned()],
            &["none"],
        )
        .await
        .expect("valid history regions");
    assert_eq!(audits.len(), 2);
    assert_eq!(audits[0].region, REGION);
    assert_eq!(audits[1].region, "eu-west-1");
    assert_eq!(audits[0].findings.len(), 1);
    assert_eq!(audits[1].findings.len(), 1);
    let first_finding_names = audits[0]
        .findings
        .iter()
        .map(|finding| finding.event_name.as_str())
        .collect::<HashSet<_>>();
    assert_eq!(
        first_finding_names,
        HashSet::from(["PutAccountDataRetention"])
    );
    let second_finding_names = audits[1]
        .findings
        .iter()
        .map(|finding| finding.event_name.as_str())
        .collect::<HashSet<_>>();
    assert_eq!(
        second_finding_names,
        HashSet::from(["PutModelInvocationLoggingConfiguration"])
    );
    assert_eq!(audits.organization_events.len(), 1);
    assert_eq!(audits.organization_events[0].event_name, "AttachPolicy");
    assert!(!audits[0].passed());
    assert!(!audits[1].passed());
}

#[tokio::test]
async fn verify_since_reads_from_its_anchor() {
    let (verifier, fixture, server) = verifier_with_default_fixture().await;
    // Whole seconds keep StartTime exact through the JSON float round trip.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    let anchor = UNIX_EPOCH + Duration::from_secs(now_secs) - Duration::from_hours(2);
    put_history_responses(
        &fixture,
        REGION,
        "PutAccountDataRetention",
        vec![cloudtrail_response(
            vec![cloudtrail_event(
                BEDROCK,
                "PutAccountDataRetention",
                REGION,
                Some(json!({"mode":"provider_data_share"})),
                None,
            )],
            None,
        )],
    );
    let error = verifier
        .verify_since_at_with_binding_inputs(
            &credentials(),
            REGION,
            Some(anchor),
            SystemTime::now(),
            &binding_inputs(&[REGION]),
            &|| {},
        )
        .await
        .expect_err("a change in the queried history fails verification");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    let requests = server.received_requests().await.expect("recorded requests");
    let bedrock_lookup = requests
        .iter()
        .find(|request| history_request_key(request) == format!("{REGION}:PutAccountDataRetention"))
        .expect("Bedrock LookupEvents request");
    let request: Value = serde_json::from_slice(&bedrock_lookup.body).expect("request JSON");
    let expected_start = anchor
        .checked_sub(Duration::from_mins(15))
        .expect("anchor start is representable")
        .duration_since(UNIX_EPOCH)
        .expect("anchor after epoch")
        .as_secs_f64();
    assert_eq!(request["StartTime"].as_f64(), Some(expected_start));
    assert_eq!(request["MaxResults"], 50);
}

#[tokio::test]
async fn verify_since_accepts_account_retention_changes_allowed_by_bindings() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    put_history_events(
        &fixture,
        REGION,
        [cloudtrail_event(
            BEDROCK,
            "PutAccountDataRetention",
            REGION,
            Some(json!({"mode":"default"})),
            None,
        )],
    );
    let now = UNIX_EPOCH + Duration::from_secs(1_796_724_100);
    verifier
        .verify_since_at_with_limits(
            &credentials(),
            REGION,
            super::history::HistoryPollOptions {
                anchor: Some(now - Duration::from_hours(1)),
                now,
                limits: super::history::HISTORY_BUDGET,
                allowed_retention_modes: &["default", "none"],
                on_incomplete: &|| {},
            },
        )
        .await
        .expect("an allowed retention mode in CloudTrail history is informational");
}

#[tokio::test]
async fn history_audit_checks_cloudtrail_events_for_the_account() {
    let (verifier, _fixture, server) = verifier_with_default_fixture().await;
    let before = SystemTime::now();
    let audits = history(&verifier).await.expect("valid history region");
    let after = SystemTime::now();
    assert!(audits[0].passed());

    let requests = server.received_requests().await.expect("recorded requests");
    let lookup = requests
        .iter()
        .find(|request| {
            history_request_key(request)
                == format!("{REGION}:PutModelInvocationLoggingConfiguration")
        })
        .expect("regional Bedrock LookupEvents request");
    let body: Value = serde_json::from_slice(&lookup.body).expect("LookupEvents request JSON");
    let start = body["StartTime"]
        .as_f64()
        .expect("LookupEvents StartTime is numeric");
    let history_range = Duration::from_hours(2_136);
    let lower_bound = before
        .checked_sub(history_range)
        .expect("history start is representable")
        .duration_since(UNIX_EPOCH)
        .expect("history start is after the epoch")
        .as_secs_f64()
        - 1.0;
    let upper_bound = after
        .checked_sub(history_range)
        .expect("history start is representable")
        .duration_since(UNIX_EPOCH)
        .expect("history start is after the epoch")
        .as_secs_f64()
        + 1.0;
    assert!(
        (lower_bound..=upper_bound).contains(&start),
        "expected a bounded history start, got {start}"
    );
}

#[tokio::test]
async fn verify_since_at_now_sends_the_anchor_start_and_end() {
    let (verifier, _fixture, server) = verifier_with_default_fixture().await;
    let now = UNIX_EPOCH + Duration::from_hours(500_000);
    let anchor = now;
    let poll = verifier
        .verify_since_at_with_limits(
            &credentials(),
            REGION,
            super::history::HistoryPollOptions {
                anchor: Some(anchor),
                now,
                limits: super::history::HISTORY_BUDGET,
                allowed_retention_modes: &["none"],
                on_incomplete: &|| {},
            },
        )
        .await
        .expect("clean history passes without C7 history");
    assert_eq!(poll.lookup_count, 7);

    let requests = server.received_requests().await.expect("recorded requests");
    let lookup = requests
        .iter()
        .find(|request| {
            history_request_key(request)
                == format!("{REGION}:PutModelInvocationLoggingConfiguration")
        })
        .expect("regional Bedrock LookupEvents request");
    let body: Value = serde_json::from_slice(&lookup.body).expect("LookupEvents request JSON");
    let expected_start = (anchor - Duration::from_mins(15))
        .duration_since(UNIX_EPOCH)
        .expect("anchor is after the epoch")
        .as_secs_f64();
    let expected_end = now
        .duration_since(UNIX_EPOCH)
        .expect("end is after the epoch")
        .as_secs_f64();
    assert_eq!(body["StartTime"].as_f64(), Some(expected_start));
    assert_eq!(body["EndTime"].as_f64(), Some(expected_end));
}

#[test]
fn cloudtrail_anchor_limits_are_enforced() {
    let now = UNIX_EPOCH + Duration::from_hours(500_000);
    let oldest_supported = now - Duration::from_hours(2_136);
    let anchor_at_boundary = oldest_supported + Duration::from_mins(15);
    let initial_range = super::history::verify_range(None, now)
        .expect("an absent anchor starts at the full history lookback");
    assert_eq!(initial_range.start, oldest_supported);
    assert_eq!(initial_range.end, now);
    let last_success = now - Duration::from_mins(4);
    let incremental_range = super::history::verify_range(Some(last_success), now)
        .expect("a successful poll advances the anchor");
    assert_eq!(
        incremental_range.start,
        last_success - Duration::from_mins(15)
    );
    assert_eq!(incremental_range.end, now);
    let range = super::history::verify_range(Some(anchor_at_boundary), now)
        .expect("anchor is at the supported boundary");
    assert_eq!(range.start, oldest_supported);
    assert_eq!(range.end, now);
    let equal_anchor =
        super::history::verify_range(Some(now), now).expect("an anchor equal to now is valid");
    assert_eq!(equal_anchor.start, now - Duration::from_mins(15));
    assert_eq!(equal_anchor.end, now);
    assert!(
        super::history::verify_range(Some(anchor_at_boundary - Duration::from_secs(1)), now)
            .is_err()
    );
    assert!(super::history::verify_range(Some(now + Duration::from_secs(1)), now).is_err());
}

#[tokio::test]
async fn verify_since_rejects_a_future_anchor_without_reading_history() {
    let (verifier, _fixture, server) = verifier_with_default_fixture().await;
    let error = verifier
        .verify_since_at_with_binding_inputs(
            &credentials(),
            REGION,
            Some(SystemTime::now() + Duration::from_secs(5)),
            SystemTime::now(),
            &binding_inputs(&[REGION]),
            &|| {},
        )
        .await
        .expect_err("a future anchor is invalid");
    assert_eq!(
        classify_verification_error(&error),
        VerificationFailureKind::Definitive
    );
    assert!(error.to_string().contains("later than the current time"));
    assert!(server
        .received_requests()
        .await
        .expect("recorded requests")
        .is_empty());
}

#[tokio::test]
async fn organizations_history_is_informational_and_not_complete() {
    let (verifier, fixture, server) = verifier_with_default_fixture().await;
    put_history_events(
        &fixture,
        "us-east-1",
        [cloudtrail_event(
            "organizations.amazonaws.com",
            "AttachPolicy",
            "us-east-1",
            Some(json!({"policyId":"p-bedrock"})),
            None,
        )],
    );
    let audits = history(&verifier)
        .await
        .expect("C7 history remains informational");

    assert!(audits[0].passed());
    assert_eq!(audits[0].findings, Vec::new());
    assert_eq!(audits.organization_events.len(), 1);
    assert_eq!(audits.organization_events[0].event_name, "AttachPolicy");
    assert!(audits.informational.iter().any(|message| {
        message.contains("C7 Organizations history") && message.contains("not a complete record")
    }));
    assert!(server
        .received_requests()
        .await
        .expect("recorded requests")
        .iter()
        .any(|request| history_request_key(request) == "us-east-1:AttachPolicy"));
}

#[tokio::test]
async fn verify_since_reads_only_regional_events_in_the_supplied_region() {
    let (verifier, _fixture, server) = verifier_with_default_fixture().await;
    let now = UNIX_EPOCH + Duration::from_hours(500_000);
    let poll = verifier
        .verify_since_at_with_limits(
            &credentials(),
            REGION,
            super::history::HistoryPollOptions {
                anchor: Some(now - Duration::from_hours(1)),
                now,
                limits: super::history::HISTORY_BUDGET,
                allowed_retention_modes: &["none"],
                on_incomplete: &|| {},
            },
        )
        .await
        .expect("regional history completed");

    assert_eq!(poll.lookup_count, 7);
    let requests = server.received_requests().await.expect("recorded requests");
    let expected = [
        "PutModelInvocationLoggingConfiguration",
        "PutAccountDataRetention",
        "PutAccountDataRetentionStorage",
        "PutTrustedAccessProgramAccountEnrollment",
        "PutOrganizationDataRetentionStorage",
        "UpdateProject",
        "PutEnforcedGuardrailConfiguration",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<HashSet<_>>();
    let lookups = requests
        .iter()
        .filter(|request| {
            request
                .headers
                .get("x-amz-target")
                .and_then(|value| value.to_str().ok())
                == Some(CLOUDTRAIL_TARGET)
        })
        .collect::<Vec<_>>();
    assert_eq!(lookups.len(), 7);
    let actual = lookups
        .iter()
        .map(|request| {
            let (region, event_name) =
                cloudtrail_request_parts(request).expect("valid CloudTrail lookup request");
            assert_eq!(region, REGION);
            event_name
        })
        .collect::<HashSet<_>>();
    assert_eq!(actual, expected);
    assert_eq!(requests.len(), lookups.len());
}

#[tokio::test]
async fn account_identity_cache_is_bound_to_the_access_key() {
    let (verifier, fixture, _server) = verifier_with_default_fixture().await;
    let selectors = vec![SELECTOR.to_owned()];
    verifier
        .audit_region_with_binding_inputs(
            &credentials(),
            REGION,
            &binding_inputs_for(&selectors, &[REGION], &["none"]),
        )
        .await
        .expect("first account audit");

    fixture.lock().expect("fixture lock").account_id = "210987654321".to_owned();
    let other_credentials = BedrockCredentials::new("AKIAOTHER", "other-secret");
    let other_account = verifier
        .audit_region_with_binding_inputs(
            &other_credentials,
            REGION,
            &binding_inputs_for(&selectors, &[REGION], &["none"]),
        )
        .await
        .expect("another access key can audit its account");
    assert!(!other_account
        .findings
        .iter()
        .any(|finding| finding.check == "C0"));

    fixture.lock().expect("fixture lock").account_id = "345678901234".to_owned();
    let changed_same_key = verifier
        .audit_region_with_binding_inputs(
            &other_credentials,
            REGION,
            &binding_inputs_for(&selectors, &[REGION], &["none"]),
        )
        .await
        .expect("identity changes are reported in the audit");
    assert!(changed_same_key
        .findings
        .iter()
        .any(|finding| finding.check == "C0"));
}

#[tokio::test]
async fn doctor_history_report_labels_the_requested_range() {
    let (verifier, _fixture, server) = verifier_with_fixture(Duration::from_secs(10)).await;
    let report = history(&verifier).await.expect("history reads complete");
    let requests = server.received_requests().await.expect("recorded requests");
    let lookup = requests
        .iter()
        .find(|request| {
            history_request_key(request)
                == format!("{REGION}:PutModelInvocationLoggingConfiguration")
        })
        .expect("regional Bedrock LookupEvents request");
    // Parse the wire numbers directly. A one-bit change in serde_json's default
    // float parser can round a timestamp to the other side of a millisecond boundary.
    let body: HashMap<String, &serde_json::value::RawValue> =
        serde_json::from_slice(&lookup.body).expect("LookupEvents request JSON");
    let start = body["StartTime"]
        .get()
        .parse::<f64>()
        .expect("LookupEvents start");
    let end = body["EndTime"]
        .get()
        .parse::<f64>()
        .expect("LookupEvents end");
    let expected =
        format!("CloudTrail history range requested: {start:.3} through {end:.3} Unix seconds UTC");
    assert!(report.informational.iter().any(|note| note == &expected));
}

#[tokio::test]
async fn regional_informational_page_cap_is_non_blocking() {
    let (verifier, fixture, server) = verifier_with_fixture(Duration::from_secs(20)).await;
    let responses = (0..super::history::MAX_PAGES)
        .map(|page| {
            let next_token = format!("page-{page}");
            cloudtrail_response(Vec::<Value>::new(), Some(&next_token))
        })
        .collect();
    put_history_responses(
        &fixture,
        REGION,
        "DeleteModelInvocationLoggingConfiguration",
        responses,
    );

    let report = history(&verifier)
        .await
        .expect("audit returns when optional regional history reaches its page cap");

    assert!(
        report.audits[0].passed(),
        "{:?}",
        report.audits[0].read_errors
    );
    assert!(report.informational.iter().any(|note| {
        note.contains("DeleteModelInvocationLoggingConfiguration") && note.contains("page limit")
    }));
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(
        requests
            .iter()
            .filter(|request| {
                history_request_key(request)
                    == format!("{REGION}:DeleteModelInvocationLoggingConfiguration")
            })
            .count(),
        super::history::MAX_PAGES
    );
}

#[tokio::test]
async fn regional_informational_deadline_is_non_blocking() {
    let (verifier, fixture, server) = verifier_with_fixture(Duration::from_secs(20)).await;
    put_history_responses(
        &fixture,
        REGION,
        "DeleteModelInvocationLoggingConfiguration",
        vec![ResponseTemplate::new(200)
            .set_delay(Duration::from_secs(10))
            .set_body_json(json!({"Events":[]}))],
    );

    let report = verifier
        .audit_history_with_limits(
            &credentials(),
            &[REGION.to_owned()],
            super::history::HistoryBudgetLimits {
                deadline: Duration::from_secs(5),
                max_requests: 256,
            },
            &["none"],
        )
        .await
        .expect("audit returns when optional regional history reaches its deadline");

    assert!(
        report.audits[0].passed(),
        "{:?}",
        report.audits[0].read_errors
    );
    assert!(report.informational.iter().any(|note| {
        note.contains("DeleteModelInvocationLoggingConfiguration") && note.contains("budget")
    }));
    assert!(report.lookup_count >= 7, "{:?}", report.lookup_count);
    assert!(server
        .received_requests()
        .await
        .expect("recorded requests")
        .iter()
        .any(|request| {
            history_request_key(request)
                == format!("{REGION}:DeleteModelInvocationLoggingConfiguration")
        }));
}

#[tokio::test]
async fn c7_informational_budget_exhaustion_does_not_fail_audit() {
    let (verifier, _fixture, _server) = verifier_with_fixture(Duration::from_secs(20)).await;
    let report = verifier
        .audit_history_with_limits(
            &credentials(),
            &[REGION.to_owned()],
            super::history::HistoryBudgetLimits {
                deadline: Duration::from_secs(20),
                max_requests: 16,
            },
            &["none"],
        )
        .await
        .expect("audit returns required results when optional history stops");

    assert!(
        report.audits[0].passed(),
        "{:?}",
        report.audits[0].read_errors
    );
    assert!(report
        .informational
        .iter()
        .any(|note| { note.contains("C7 Organizations history") && note.contains("budget") }));
}
