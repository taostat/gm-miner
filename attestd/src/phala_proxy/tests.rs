#![expect(clippy::unwrap_used, reason = "test servers are local")]

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{Request, Response, StatusCode};
use futures_util::StreamExt as _;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::gateway_contract::{gateway_status_verdict, signals_drain, GatewayStatusVerdict};
use crate::phala_proxy::forward::{
    Outcome, PhalaProxy, StreamAbort, CHECKOUT_DEADLINE, COLD_OPENS, INFERENCE_BUDGET,
};
use crate::phala_proxy::link::{
    fetch_receipt, fetch_unauthenticated, Clock, Connection, Exchange, Grant, Link, OnLapse,
    Upstream, MIN_REMAINING,
};
use crate::phala_proxy::tail::tests::{content, sse, usage};
use crate::phala_proxy::{ProxyError, CHAT_COMPLETIONS, SELECTOR_HEADER};

const MODEL: &str = "phala/glm-5.3-uncensored";
const RECEIPT: &str = "rcpt_0123-abc";
const ATTESTATION: &str = "/v1/aci/attestation";
const RECEIPT_PATH: &str = "/v1/aci/receipts/rcpt_0123-abc";
const SESSION_PATH: &str = "/v1/aci/sessions/s-1";
const START: u64 = 1_800_000_000;
const TTL: u64 = 300;

/// A clock the test moves.
struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now(&self) -> Result<u64, ProxyError> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}

impl ManualClock {
    fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy)]
enum Verdict {
    Verified,
    Rejected,
    Unavailable,
}

/// What a verification was asked to check.
struct Checked {
    model: &'static str,
    receipt_id: String,
    request_sha256: [u8; 32],
    response_sha256: [u8; 32],
}

/// A fake attestation, valid for [`Fake::ttl`] from when it was made.
struct FakeGrant {
    attested_at: u64,
    valid_until: u64,
    keyset: u64,
    spki_sha256: [u8; 32],
}

impl Grant for FakeGrant {
    fn valid_until(&self) -> u64 {
        self.valid_until
    }

    fn covers(&self, sent_at: u64) -> bool {
        (self.attested_at..self.valid_until).contains(&sent_at)
    }

    fn renews(&self, previous: &Self) -> bool {
        self.keyset == previous.keyset
    }

    fn spki_sha256(&self) -> [u8; 32] {
        self.spki_sha256
    }
}

/// The gateway played by a wiremock server over plain HTTP/1.1. Attesting
/// is a GET of [`ATTESTATION`] on the connection; verifying fetches the
/// receipt, then the session, over the link, then answers `verdict`.
struct Fake {
    server: MockServer,
    clock: Arc<ManualClock>,
    verdict: Verdict,
    ttl: u64,
    opened: AtomicUsize,
    attesting: AtomicUsize,
    most_attesting: AtomicUsize,
    /// Keysets the next attestations serve, last first; 1 once empty.
    keysets: Mutex<Vec<u64>>,
    checked: Mutex<Vec<Checked>>,
    /// When set, verification waits for it before answering.
    gate: Option<Arc<tokio::sync::Notify>>,
    /// Connect here instead of the mock server.
    address: Option<std::net::SocketAddr>,
    /// How many of the next opens hand back an already closed connection.
    closed_opens: Mutex<usize>,
    /// Seconds that pass between the response and its receipt fetch, as
    /// a long generation takes.
    before_receipt: AtomicU64,
    /// When set, a cached session covers the receipt and none is fetched.
    session_cached: std::sync::atomic::AtomicBool,
    /// Seconds that pass after an attestation is issued, before it is used.
    attest_takes: AtomicU64,
    /// Seconds that pass between the receipt and session fetches.
    after_receipt: AtomicU64,
    /// Seconds that pass after the session is fetched.
    after_session: AtomicU64,
    /// When set, a connection task keeps running after its transport ends,
    /// until it is aborted, as one with a request still pending would.
    lingering_drivers: bool,
    /// The task of every connection opened.
    drivers: Mutex<Vec<tokio::task::AbortHandle>>,
    /// The challenge of every attestation, in order, from the production
    /// nonce source.
    nonces: Mutex<Vec<String>>,
}

#[async_trait]
impl Upstream for Fake {
    type Grant = FakeGrant;

    async fn connect(&self, _: usize) -> Result<Connection, ProxyError> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        let address = self.address.unwrap_or(*self.server.address());
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let (sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        let lingering = self.lingering_drivers;
        let driver = tokio::spawn(async move {
            let ended = driver.await;
            if lingering {
                std::future::pending::<()>().await;
            }
            ended
        });
        self.drivers.lock().unwrap().push(driver.abort_handle());
        let closing = {
            let mut left = self.closed_opens.lock().unwrap();
            let closing = *left > 0;
            *left = left.saturating_sub(1);
            closing
        };
        if closing {
            driver.abort();
        }
        Ok(Connection {
            sender,
            driver,
            spki_sha256: [9; 32],
        })
    }

    async fn attest(
        &self,
        sender: &mut SendRequest<Body>,
        spki_sha256: [u8; 32],
    ) -> Result<FakeGrant, ProxyError> {
        let attesting = self.attesting.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_attesting.fetch_max(attesting, Ordering::SeqCst);
        let nonce = hex::encode(crate::tee_evidence::random_nonce());
        self.nonces.lock().unwrap().push(nonce.clone());
        let fetched = fetch_unauthenticated(sender, &format!("{ATTESTATION}?nonce={nonce}")).await;
        self.attesting.fetch_sub(1, Ordering::SeqCst);
        fetched.map_err(|error| ProxyError::unavailable(format_args!("report: {error}")))?;
        let now = self.clock.now()?;
        self.clock.advance(self.attest_takes.load(Ordering::SeqCst));
        Ok(FakeGrant {
            attested_at: now,
            valid_until: now + self.ttl,
            keyset: self.keysets.lock().unwrap().pop().unwrap_or(1),
            spki_sha256,
        })
    }

    async fn verify(
        &self,
        link: &mut Link<'_, Self>,
        exchange: &Exchange,
        response_sha256: [u8; 32],
    ) -> Result<(), ProxyError> {
        self.checked.lock().unwrap().push(Checked {
            model: exchange.model,
            receipt_id: exchange.receipt_id.clone(),
            request_sha256: exchange.request_sha256,
            response_sha256,
        });
        if let Some(gate) = &self.gate {
            gate.notified().await;
        }
        self.clock
            .advance(self.before_receipt.load(Ordering::SeqCst));
        fetch_receipt(link, &exchange.receipt_id, &exchange.api_key).await?;
        self.clock
            .advance(self.after_receipt.load(Ordering::SeqCst));
        if !self.session_cached.load(Ordering::SeqCst) {
            link.get(SESSION_PATH, None).await?;
        }
        self.clock
            .advance(self.after_session.load(Ordering::SeqCst));
        match self.verdict {
            Verdict::Verified => Ok(()),
            Verdict::Rejected => Err(ProxyError::rejected("receipt signature")),
            Verdict::Unavailable => Err(ProxyError::unavailable("rpc unreachable")),
        }
    }
}

impl Fake {
    fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    fn checked(&self) -> usize {
        self.checked.lock().unwrap().len()
    }

    async fn received(&self, wanted: &str) -> Vec<wiremock::Request> {
        let mut received = Vec::new();
        for request in self.server.received_requests().await.unwrap() {
            if request.url.path() == wanted {
                received.push(request);
            }
        }
        received
    }

    /// Every request in order: its path and whether it carried the key.
    async fn log(&self) -> Vec<(String, bool)> {
        let mut log = Vec::new();
        for request in self.server.received_requests().await.unwrap() {
            let keyed = request.headers.contains_key("authorization");
            log.push((request.url.path().to_owned(), keyed));
        }
        log
    }
}

struct Setup {
    verdict: Verdict,
    ttl: u64,
    reply: ResponseTemplate,
    checkout_deadline: Duration,
    cold_opens: usize,
    inference_budget: Duration,
}

impl Setup {
    fn new(verdict: Verdict, reply: ResponseTemplate) -> Self {
        Self {
            verdict,
            ttl: TTL,
            reply,
            checkout_deadline: CHECKOUT_DEADLINE,
            cold_opens: COLD_OPENS,
            inference_budget: INFERENCE_BUDGET,
        }
    }

    async fn build(self) -> PhalaProxy<Fake> {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(CHAT_COMPLETIONS))
            .respond_with(self.reply)
            .mount(&server)
            .await;
        Mock::given(path(ATTESTATION))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .with_priority(10)
            .mount(&server)
            .await;
        Mock::given(path(RECEIPT_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .with_priority(10)
            .mount(&server)
            .await;
        Mock::given(path(SESSION_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;
        let clock = Arc::new(ManualClock(AtomicU64::new(START)));
        let fake = Fake {
            server,
            clock: Arc::clone(&clock),
            verdict: self.verdict,
            ttl: self.ttl,
            opened: AtomicUsize::new(0),
            attesting: AtomicUsize::new(0),
            most_attesting: AtomicUsize::new(0),
            keysets: Mutex::new(Vec::new()),
            checked: Mutex::new(Vec::new()),
            gate: None,
            address: None,
            closed_opens: Mutex::new(0),
            before_receipt: AtomicU64::new(0),
            after_receipt: AtomicU64::new(0),
            after_session: AtomicU64::new(0),
            attest_takes: AtomicU64::new(0),
            session_cached: std::sync::atomic::AtomicBool::new(false),
            lingering_drivers: false,
            drivers: Mutex::new(Vec::new()),
            nonces: Mutex::new(Vec::new()),
        };
        PhalaProxy::with_clock(
            fake,
            clock,
            self.checkout_deadline,
            self.cold_opens,
            self.inference_budget,
        )
    }
}

async fn proxy(verdict: Verdict, reply: ResponseTemplate) -> PhalaProxy<Fake> {
    Setup::new(verdict, reply).build().await
}

fn completion() -> String {
    json!({"model": MODEL, "choices": [{"message": {"content": "secret answer"}}],
           "usage": {"prompt_tokens": 3, "completion_tokens": 2}})
    .to_string()
}

fn receipted(content_type: &str, body: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("x-receipt-id", RECEIPT)
        .set_body_raw(body.as_bytes().to_vec(), content_type)
}

fn completed() -> ResponseTemplate {
    receipted("application/json", &completion())
}

fn streamed() -> (String, ResponseTemplate) {
    let body = sse(&[&content("hi"), &usage(), "[DONE]"]);
    let reply = receipted("text/event-stream", &body);
    (body, reply)
}

fn chat(stream: bool) -> Value {
    json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}], "stream": stream})
}

fn request(body: &Value) -> Request<Body> {
    Request::post(CHAT_COMPLETIONS)
        .header(SELECTOR_HEADER, MODEL)
        .header(AUTHORIZATION, "Bearer rp-test")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn text(response: Response<Body>) -> String {
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

/// The bytes a stream delivered before it ended, and whether it ended in an
/// error.
async fn delivered(response: Response<Body>) -> (String, bool) {
    let (delivered, abort) = delivered_until(response).await;
    (delivered, abort.is_some())
}

/// The bytes a stream delivered before it ended, and the kind of
/// [`StreamAbort`] that ended it, if one did.
async fn delivered_until(response: Response<Body>) -> (String, Option<(&'static str, Outcome)>) {
    let mut frames = response.into_body().into_data_stream();
    let mut delivered = Vec::new();
    while let Some(frame) = frames.next().await {
        match frame {
            Ok(bytes) => delivered.extend_from_slice(&bytes),
            Err(error) => {
                let abort = abort_kind(&error).unwrap();
                return (String::from_utf8(delivered).unwrap(), Some(abort));
            }
        }
    }
    (String::from_utf8(delivered).unwrap(), None)
}

fn abort_kind(error: &(dyn std::error::Error + 'static)) -> Option<(&'static str, Outcome)> {
    let mut cause = Some(error);
    while let Some(error) = cause {
        let io = error.downcast_ref::<std::io::Error>();
        if let Some(abort) = io.and_then(|io| io.get_ref()?.downcast_ref::<StreamAbort>()) {
            return Some((abort.kind(), abort.outcome()));
        }
        cause = error.source();
    }
    None
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Mount `reply` for the receipt ahead of the default, `times` times.
async fn receipt_answers(proxy: &PhalaProxy<Fake>, reply: ResponseTemplate, times: u64) {
    Mock::given(path(RECEIPT_PATH))
        .respond_with(reply)
        .up_to_n_times(times)
        .with_priority(1)
        .mount(&proxy.upstream().server)
        .await;
}

/// Attestations after the first `good` ones answer `status`.
async fn attestations_fail_after(proxy: &PhalaProxy<Fake>, good: u64, status: u16) {
    let server = &proxy.upstream().server;
    if good > 0 {
        Mock::given(path(ATTESTATION))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .up_to_n_times(good)
            .with_priority(1)
            .mount(server)
            .await;
    }
    Mock::given(path(ATTESTATION))
        .respond_with(ResponseTemplate::new(status))
        .with_priority(2)
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_completion_is_released_only_after_its_exact_bytes_verify() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, completion());
    let sent = proxy.upstream().received(CHAT_COMPLETIONS).await;
    assert_eq!(sent[0].headers["authorization"], "Bearer rp-test");
    assert_eq!(sent[0].headers["host"], "api.redpill.ai");
    assert!(!sent[0].headers.contains_key(SELECTOR_HEADER));
    let checked = proxy.upstream().checked.lock().unwrap();
    assert_eq!(checked[0].model, MODEL);
    assert_eq!(checked[0].receipt_id, RECEIPT);
    assert_eq!(checked[0].request_sha256, sha256(&sent[0].body));
    assert_eq!(checked[0].response_sha256, sha256(completion().as_bytes()));
}

#[tokio::test]
async fn a_completion_that_fails_verification_is_never_released() {
    for (verdict, status) in [
        (Verdict::Rejected, StatusCode::BAD_GATEWAY),
        (Verdict::Unavailable, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let proxy = proxy(verdict, completed()).await;
        let response = proxy.forward(request(&chat(false))).await;
        assert_eq!(response.status(), status);
        let body = text(response).await;
        assert!(!body.contains("secret answer"), "{body}");
        assert!(!body.contains("usage"), "{body}");
    }
}

#[tokio::test]
async fn a_response_without_one_plain_receipt_id_is_never_released() {
    let missing = ResponseTemplate::new(200).set_body_raw(completion(), "application/json");
    let unsafe_id = completed().insert_header("x-receipt-id", "../sessions/x");
    let two_ids = completed().append_header("x-receipt-id", "rcpt_other");
    for reply in [missing, unsafe_id, two_ids] {
        let proxy = proxy(Verdict::Verified, reply).await;
        let response = proxy.forward(request(&chat(true))).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(!text(response).await.contains("secret answer"));
        assert_eq!(proxy.upstream().checked(), 0);
    }
}

#[tokio::test]
async fn a_verified_stream_passes_content_then_releases_usage_and_done() {
    let (body, reply) = streamed();
    let proxy = proxy(Verdict::Verified, reply).await;
    let response = proxy.forward(request(&chat(true))).await;
    assert_eq!(response.headers()[CONTENT_TYPE], "text/event-stream");
    let (delivered, failed) = delivered(response).await;
    assert!(!failed);
    assert_eq!(delivered, body);
    let sent = proxy.upstream().received(CHAT_COMPLETIONS).await;
    let payload: Value = serde_json::from_slice(&sent[0].body).unwrap();
    assert_eq!(payload["stream_options"]["include_usage"], true);
    let checked = proxy.upstream().checked.lock().unwrap();
    assert_eq!(checked[0].request_sha256, sha256(&sent[0].body));
    assert_eq!(checked[0].response_sha256, sha256(body.as_bytes()));
}

#[tokio::test]
async fn a_failure_is_an_http_error_before_headers_and_an_abort_after() {
    let refused = ResponseTemplate::new(503).set_body_string("busy");
    let before_headers = proxy(Verdict::Verified, refused).await;
    let response = before_headers.forward(request(&chat(true))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()[CONTENT_TYPE], "application/json");

    for (verdict, kind) in [
        (
            Verdict::Rejected,
            ("gm_redpill_attestation_rejected", Outcome::Rejected),
        ),
        (
            Verdict::Unavailable,
            ("gm_redpill_attestation_unavailable", Outcome::Unavailable),
        ),
    ] {
        let (_, reply) = streamed();
        let proxy = proxy(verdict, reply).await;
        let response = proxy.forward(request(&chat(true))).await;
        assert_eq!(response.status(), StatusCode::OK);
        let (delivered, abort) = delivered_until(response).await;
        assert_eq!(abort, Some(kind), "the stream must end in an error");
        assert_eq!(delivered, sse(&[&content("hi")]));
        assert_eq!(proxy.upstream().checked(), 1);
    }
}

#[tokio::test]
async fn a_stream_that_ends_without_usage_or_done_is_not_verified_or_released() {
    for body in [
        sse(&[&content("hi"), "[DONE]"]),
        sse(&[&content("hi"), &usage()]),
    ] {
        let proxy = proxy(Verdict::Verified, receipted("text/event-stream", &body)).await;
        let (delivered, abort) = delivered_until(proxy.forward(request(&chat(true))).await).await;
        assert_eq!(
            abort,
            Some(("gm_redpill_stream_incomplete", Outcome::Unavailable))
        );
        assert!(!delivered.contains("usage") && !delivered.contains("[DONE]"));
        assert_eq!(proxy.upstream().checked(), 0);
    }
}

#[tokio::test]
async fn stream_content_arrives_before_verification_ends_and_the_tail_after() {
    let (_, reply) = streamed();
    let gate = Arc::new(tokio::sync::Notify::new());
    let mut setup = Setup::new(Verdict::Verified, reply).build().await;
    gated(&mut setup, Arc::clone(&gate));
    let response = setup.forward(request(&chat(true))).await;
    let mut frames = response.into_body().into_data_stream();
    let first = frames.next().await.unwrap().unwrap();
    assert_eq!(&first[..], sse(&[&content("hi")]).as_bytes());
    let held = tokio::spawn(async move { frames.next().await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !held.is_finished(),
        "the tail was released before verification"
    );
    assert_eq!(setup.upstream().checked(), 1);
    gate.notify_one();
    let tail = held.await.unwrap().unwrap().unwrap();
    assert_eq!(&tail[..], sse(&[&usage(), "[DONE]"]).as_bytes());
}

fn gated(proxy: &mut PhalaProxy<Fake>, gate: Arc<tokio::sync::Notify>) {
    proxy.upstream_mut().gate = Some(gate);
}

#[tokio::test]
async fn requests_off_the_contract_are_refused_before_any_connection() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    let mut wrong_path = request(&chat(false));
    *wrong_path.uri_mut() = "/v1/completions".parse().unwrap();
    let mut wrong_method = request(&chat(false));
    *wrong_method.method_mut() = axum::http::Method::GET;
    let mut no_selector = request(&chat(false));
    no_selector.headers_mut().remove(SELECTOR_HEADER);
    let mut two_selectors = request(&chat(false));
    two_selectors
        .headers_mut()
        .append(SELECTOR_HEADER, MODEL.parse().unwrap());
    let mut other_model = chat(false);
    other_model["model"] = json!("phala/qwen4-35b-a3b-uncensored");
    let mut bad_stream = chat(false);
    bad_stream["stream"] = json!("yes");
    let mut bad_options = chat(true);
    bad_options["stream_options"] = json!(1);
    let duplicate = Request::post(CHAT_COMPLETIONS)
        .header(SELECTOR_HEADER, MODEL)
        .header(AUTHORIZATION, "Bearer rp-test")
        .body(Body::from(format!(
            r#"{{"model":"{MODEL}","model":"phala/glm-5.3","messages":[]}}"#
        )))
        .unwrap();
    let not_json = Request::post(CHAT_COMPLETIONS)
        .header(SELECTOR_HEADER, MODEL)
        .header(AUTHORIZATION, "Bearer rp-test")
        .body(Body::from("[]"))
        .unwrap();
    for refused in [
        wrong_path,
        wrong_method,
        no_selector,
        two_selectors,
        request(&other_model),
        request(&bad_stream),
        request(&bad_options),
        duplicate,
        not_json,
    ] {
        let response = proxy.forward(refused).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            gateway_status_verdict(response.status()),
            GatewayStatusVerdict::BuyerError
        );
    }
    assert_eq!(proxy.upstream().opened(), 0);
}

#[tokio::test]
async fn a_model_this_worker_does_not_serve_is_rerouted_not_a_buyer_error() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    let mut off_list = request(&chat(false));
    off_list
        .headers_mut()
        .insert(SELECTOR_HEADER, "phala/glm-5.3".parse().unwrap());
    let response = proxy.forward(off_list).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        gateway_status_verdict(response.status()),
        GatewayStatusVerdict::RerouteModel
    );
    assert_eq!(proxy.upstream().opened(), 0);
}

#[tokio::test]
async fn a_request_body_that_breaks_off_is_not_reported_as_too_large() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    let broken = futures_util::stream::iter([
        Ok(axum::body::Bytes::from_static(b"{\"model\"")),
        Err(std::io::Error::other("client went away")),
    ]);
    let mut request = request(&chat(false));
    *request.body_mut() = Body::from_stream(broken);
    let response = proxy.forward(request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = text(response).await;
    assert!(!body.contains("exceeds"), "{body}");
    assert_eq!(proxy.upstream().opened(), 0);
}

#[tokio::test]
async fn a_missing_credential_reads_as_a_worker_account_failure() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    for authorization in [None, Some("Bearer "), Some("Basic abc")] {
        let mut unauthenticated = request(&chat(false));
        unauthenticated.headers_mut().remove(AUTHORIZATION);
        if let Some(value) = authorization {
            unauthenticated
                .headers_mut()
                .insert(AUTHORIZATION, value.parse().unwrap());
        }
        let response = proxy.forward(unauthenticated).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(signals_drain(&text(response).await));
    }
    assert_eq!(proxy.upstream().opened(), 0);
}

#[tokio::test]
async fn an_upstream_421_never_reads_as_a_local_key_slot_mismatch() {
    let reply = ResponseTemplate::new(StatusCode::MISDIRECTED_REQUEST);
    let proxy = proxy(Verdict::Verified, reply).await;
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn an_upstream_error_passes_its_status_and_keeps_the_connection() {
    for (status, drain) in [
        (StatusCode::PAYMENT_REQUIRED, true),
        (StatusCode::UNAUTHORIZED, true),
        (StatusCode::TOO_MANY_REQUESTS, false),
        (StatusCode::INTERNAL_SERVER_ERROR, false),
    ] {
        let reply = ResponseTemplate::new(status).set_body_string("relay detail");
        let proxy = proxy(Verdict::Verified, reply).await;
        for _ in 0..2 {
            let response = proxy.forward(request(&chat(false))).await;
            assert_eq!(response.status(), status);
            let body = text(response).await;
            assert!(!body.contains("relay detail"), "{body}");
            assert_eq!(signals_drain(&body), drain, "{body}");
        }
        assert_eq!(proxy.upstream().checked(), 0);
        assert_eq!(proxy.upstream().opened(), 1, "{status}");
    }
}

#[tokio::test]
async fn an_upstream_quota_error_passes_its_code_and_retry_after_only() {
    let reply = ResponseTemplate::new(429)
        .insert_header("retry-after", "12")
        .insert_header("x-request-trace", "internal")
        .set_body_json(json!({"error": {"code": "insufficient_quota", "message": "acct 7"}}));
    let proxy = proxy(Verdict::Verified, reply).await;
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers()[RETRY_AFTER], "12");
    assert!(!response.headers().contains_key("x-request-trace"));
    let body = text(response).await;
    assert!(signals_drain(&body), "{body}");
    assert!(!body.contains("acct 7"), "{body}");
}

#[tokio::test]
async fn a_rejected_connection_is_retired_and_others_are_reused() {
    for (verdict, opened) in [
        (Verdict::Verified, 1),
        (Verdict::Unavailable, 1),
        (Verdict::Rejected, 2),
    ] {
        let proxy = proxy(verdict, completed()).await;
        proxy.forward(request(&chat(false))).await;
        proxy.forward(request(&chat(false))).await;
        assert_eq!(proxy.upstream().opened(), opened);
    }
}

#[tokio::test]
async fn a_pooled_connection_is_reused_at_240_seconds_left_and_replaced_at_239() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    proxy.forward(request(&chat(false))).await;
    proxy.upstream().clock.advance(TTL - MIN_REMAINING);
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(proxy.upstream().opened(), 1);
    proxy.upstream().clock.advance(1);
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(proxy.upstream().opened(), 2);
}

#[tokio::test]
async fn a_new_connection_too_close_to_its_end_is_retried_then_unavailable() {
    let mut setup = Setup::new(Verdict::Verified, completed());
    setup.ttl = MIN_REMAINING - 1;
    let proxy = setup.build().await;
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(proxy.upstream().opened(), 3);
    assert_eq!(proxy.upstream().received(CHAT_COMPLETIONS).await.len(), 0);
}

#[tokio::test]
async fn a_connection_the_gateway_closes_right_after_attestation_is_replaced() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    *proxy.upstream().closed_opens.lock().unwrap() = 1;
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(proxy.upstream().opened(), 2);

    let proxy = proxy_with_closed_opens(usize::MAX).await;
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(proxy.upstream().checked(), 0);
}

async fn proxy_with_closed_opens(count: usize) -> PhalaProxy<Fake> {
    let proxy = proxy(Verdict::Verified, completed()).await;
    *proxy.upstream().closed_opens.lock().unwrap() = count;
    proxy
}

#[tokio::test]
async fn opening_a_connection_stops_at_its_deadline() {
    let mut setup = Setup::new(Verdict::Verified, completed());
    setup.checkout_deadline = Duration::from_millis(300);
    let proxy = setup.build().await;
    Mock::given(path(ATTESTATION))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .with_priority(1)
        .mount(&proxy.upstream().server)
        .await;
    let started = std::time::Instant::now();
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn cold_opens_beyond_the_cap_wait_their_turn() {
    let mut setup = Setup::new(Verdict::Verified, completed());
    setup.cold_opens = 1;
    let proxy = setup.build().await;
    Mock::given(path(ATTESTATION))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{}")
                .set_delay(Duration::from_millis(150)),
        )
        .with_priority(1)
        .mount(&proxy.upstream().server)
        .await;
    let requests = (0..3).map(|_| proxy.forward(request(&chat(false))));
    for response in futures_util::future::join_all(requests).await {
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert_eq!(proxy.upstream().most_attesting.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_connection_given_back_wakes_a_request_waiting_for_an_open_slot() {
    let mut setup = Setup::new(Verdict::Verified, completed());
    setup.cold_opens = 1;
    let proxy = setup.build().await;
    let held = proxy.checkout().await.unwrap();
    // Every later attestation hangs past the test, holding the only slot.
    Mock::given(path(ATTESTATION))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{}")
                .set_delay(Duration::from_secs(60)),
        )
        .with_priority(1)
        .mount(&proxy.upstream().server)
        .await;
    let opening = proxy.forward(request(&chat(false)));
    tokio::pin!(opening);
    let slot_taken = async {
        while proxy.upstream().attesting.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    };
    tokio::select! {
        _ = &mut opening => panic!("the gated open finished"),
        () = slot_taken => {}
    }
    let waiting = async {
        let response = proxy.forward(request(&chat(false))).await;
        assert_eq!(response.status(), StatusCode::OK);
    };
    let give_back = async {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        proxy.give_back(held);
    };
    let served = async { tokio::join!(waiting, give_back) };
    tokio::select! {
        _ = &mut opening => panic!("the gated open finished"),
        served = tokio::time::timeout(Duration::from_secs(3), served) => {
            assert!(served.is_ok(), "the waiting request did not take the returned connection");
        }
    }
    assert_eq!(
        proxy.upstream().opened(),
        2,
        "the held connection and the gated open"
    );
}

#[tokio::test]
async fn a_queued_request_keeps_its_place_when_another_takes_the_returned_connection() {
    let mut setup = Setup::new(Verdict::Verified, completed());
    setup.cold_opens = 1;
    let proxy = setup.build().await;
    let held = proxy.checkout().await.unwrap();
    let slot = proxy.hold_cold_open().unwrap();
    let older = proxy.forward(request(&chat(false)));
    tokio::pin!(older);
    assert!(futures_util::poll!(&mut older).is_pending());
    let younger = proxy.forward(request(&chat(false)));
    tokio::pin!(younger);
    assert!(futures_util::poll!(&mut younger).is_pending());

    proxy.give_back(held);
    let taken = proxy.checkout().await.unwrap();
    assert!(futures_util::poll!(&mut older).is_pending());
    drop(slot);
    for _ in 0..10 {
        assert!(futures_util::poll!(&mut younger).is_pending());
    }
    assert_eq!(
        proxy.upstream().opened(),
        1,
        "the younger request took the slot ahead of the older one"
    );

    let both = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(older, younger)
    })
    .await;
    assert!(both.is_ok(), "a queued request did not finish");
    let (older, younger) = both.unwrap();
    assert_eq!(older.status(), StatusCode::OK);
    assert_eq!(younger.status(), StatusCode::OK);
    drop(taken);
}

#[tokio::test]
async fn a_request_queued_for_an_open_takes_a_connection_returned_meanwhile() {
    let mut setup = Setup::new(Verdict::Verified, completed());
    setup.cold_opens = 1;
    let proxy = setup.build().await;
    Mock::given(path(ATTESTATION))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{}")
                .set_delay(Duration::from_millis(300)),
        )
        .with_priority(1)
        .mount(&proxy.upstream().server)
        .await;
    let requests = (0..3).map(|_| proxy.forward(request(&chat(false))));
    for response in futures_util::future::join_all(requests).await {
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert_eq!(
        proxy.upstream().opened(),
        2,
        "the third request waited behind the second open and found the first connection back"
    );
}

#[tokio::test]
async fn a_stream_that_outlives_its_attestation_re_attests_the_connection_then_fetches() {
    let (body, reply) = streamed();
    let proxy = proxy(Verdict::Verified, reply).await;
    proxy
        .upstream()
        .before_receipt
        .store(TTL + 100, Ordering::SeqCst);
    let (delivered, failed) = delivered(proxy.forward(request(&chat(true))).await).await;
    assert!(!failed);
    assert_eq!(delivered, body);
    let log = proxy.upstream().log().await;
    let expected = [
        (ATTESTATION.to_owned(), false),
        (CHAT_COMPLETIONS.to_owned(), true),
        (ATTESTATION.to_owned(), false),
        (RECEIPT_PATH.to_owned(), true),
        (SESSION_PATH.to_owned(), false),
    ];
    assert_eq!(log, expected);
    assert_eq!(proxy.upstream().opened(), 1);
    let (_, abort) = delivered_until(proxy.forward(request(&chat(true))).await).await;
    assert_eq!(abort, None);
    assert_eq!(
        proxy.upstream().opened(),
        1,
        "the re-attested connection is reused"
    );
}

#[tokio::test]
async fn each_attestation_of_a_connection_sends_a_fresh_challenge() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    proxy
        .upstream()
        .before_receipt
        .store(TTL + 100, Ordering::SeqCst);
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(proxy.upstream().opened(), 1);
    let mut sent = Vec::new();
    for attestation in proxy.upstream().received(ATTESTATION).await {
        let (_, nonce) = attestation
            .url
            .query_pairs()
            .find(|(name, _)| name == "nonce")
            .unwrap();
        sent.push(nonce.into_owned());
    }
    assert_eq!(sent, *proxy.upstream().nonces.lock().unwrap());
    assert_eq!(sent.len(), 2, "the initial attestation and its renewal");
    assert_eq!(sent[0].len(), 64);
    assert_ne!(sent[0], sent[1]);
}

#[tokio::test]
async fn a_stream_whose_re_attestation_fails_aborts_without_usage_or_the_key() {
    let (_, reply) = streamed();
    let failed_report = proxy(Verdict::Verified, reply).await;
    attestations_fail_after(&failed_report, 1, 500).await;
    let (_, reply) = streamed();
    let other_keyset = proxy(Verdict::Verified, reply).await;
    *other_keyset.upstream().keysets.lock().unwrap() = vec![2, 1];
    for proxy in [failed_report, other_keyset] {
        proxy
            .upstream()
            .before_receipt
            .store(TTL + 100, Ordering::SeqCst);
        let response = proxy.forward(request(&chat(true))).await;
        assert_eq!(response.status(), StatusCode::OK);
        let (delivered, failed) = delivered(response).await;
        assert!(failed);
        assert_eq!(delivered, sse(&[&content("hi")]));
        assert_eq!(proxy.upstream().received(RECEIPT_PATH).await.len(), 0);
        assert_eq!(proxy.upstream().opened(), 1, "no reconnect");
    }
}

#[tokio::test]
async fn verification_that_outlasts_the_attestation_re_attests_before_accepting() {
    let renewed = proxy(Verdict::Verified, completed()).await;
    renewed
        .upstream()
        .after_session
        .store(TTL, Ordering::SeqCst);
    let response = renewed.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(renewed.upstream().received(ATTESTATION).await.len(), 2);

    let proxy = proxy(Verdict::Verified, completed()).await;
    attestations_fail_after(&proxy, 1, 500).await;
    proxy.upstream().after_session.store(TTL, Ordering::SeqCst);
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!text(response).await.contains("secret answer"));
}

#[tokio::test]
async fn the_key_is_never_sent_once_the_attestation_has_lapsed() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    let mut connection = proxy.checkout().await.unwrap();
    proxy.upstream().clock.advance(TTL);
    let clock = Arc::clone(&proxy.upstream().clock);
    let mut link = Link::new(proxy.upstream(), &*clock, &mut connection);
    let error = link
        .send(request(&chat(false)), OnLapse::Fail)
        .await
        .unwrap_err();
    assert!(matches!(error, ProxyError::Unavailable(_)), "{error}");
    assert_eq!(proxy.upstream().received(CHAT_COMPLETIONS).await.len(), 0);

    attestations_fail_after(&proxy, 0, 500).await;
    let error = link.get(RECEIPT_PATH, Some("rp-test")).await.unwrap_err();
    assert!(matches!(error, ProxyError::Unavailable(_)), "{error}");
    assert_eq!(proxy.upstream().received(RECEIPT_PATH).await.len(), 0);
}

#[tokio::test]
async fn a_receipt_is_polled_until_the_gateway_has_it() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    receipt_answers(&proxy, ResponseTemplate::new(404), 2).await;
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let receipts = proxy.upstream().received(RECEIPT_PATH).await;
    assert_eq!(receipts.len(), 3);
    assert_eq!(receipts[2].headers["authorization"], "Bearer rp-test");
}

#[tokio::test]
async fn a_receipt_the_gateway_will_not_serve_or_serves_too_late_is_unavailable() {
    for reply in [
        ResponseTemplate::new(500),
        ResponseTemplate::new(404),
        ResponseTemplate::new(200).set_delay(Duration::from_secs(25)),
    ] {
        let proxy = proxy(Verdict::Verified, completed()).await;
        receipt_answers(&proxy, reply, u64::MAX).await;
        let started = std::time::Instant::now();
        let response = proxy.forward(request(&chat(false))).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(started.elapsed() < Duration::from_secs(15));
    }
}

#[tokio::test]
async fn evidence_is_unavailable_once_the_gateway_closes_the_connection() {
    let closing = completed().insert_header("connection", "close");
    let proxy = proxy(Verdict::Verified, closing).await;
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(proxy.upstream().received(RECEIPT_PATH).await.len(), 0);
    assert_eq!(
        proxy.upstream().opened(),
        1,
        "evidence went out on another connection"
    );
}

#[tokio::test]
async fn a_response_cut_off_mid_body_is_unavailable_and_not_verified() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = vec![0; 65536];
        let _ = socket.read(&mut request).await.unwrap();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")
            .await
            .unwrap();
        let _ = socket.read(&mut request).await.unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\nx-receipt-id: {RECEIPT}\r\ncontent-length: 100\r\n\r\n{{\"partial"
        );
        socket.write_all(head.as_bytes()).await.unwrap();
    });
    let mut proxy = proxy(Verdict::Verified, completed()).await;
    proxy.upstream_mut().address = Some(address);
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(proxy.upstream().checked(), 0);
}

#[tokio::test]
async fn a_lapse_between_receipt_and_session_re_attests_before_the_session() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    proxy.upstream().after_receipt.store(TTL, Ordering::SeqCst);
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let log = proxy.upstream().log().await;
    let expected = [
        (ATTESTATION.to_owned(), false),
        (CHAT_COMPLETIONS.to_owned(), true),
        (RECEIPT_PATH.to_owned(), true),
        (ATTESTATION.to_owned(), false),
        (SESSION_PATH.to_owned(), false),
    ];
    assert_eq!(log, expected);
}

#[tokio::test]
async fn a_lapse_or_close_between_receipt_and_session_fails_without_reconnecting() {
    let failed_report = proxy(Verdict::Verified, completed()).await;
    attestations_fail_after(&failed_report, 1, 500).await;
    failed_report
        .upstream()
        .after_receipt
        .store(TTL, Ordering::SeqCst);
    let closed = proxy(Verdict::Verified, completed()).await;
    receipt_answers(
        &closed,
        ResponseTemplate::new(200)
            .insert_header("connection", "close")
            .set_body_string("{}"),
        1,
    )
    .await;
    for proxy in [failed_report, closed] {
        let response = proxy.forward(request(&chat(false))).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!text(response).await.contains("secret answer"));
        assert_eq!(proxy.upstream().received(SESSION_PATH).await.len(), 0);
        assert_eq!(proxy.upstream().opened(), 1, "no reconnect");
    }
}

#[tokio::test]
async fn an_inference_request_needs_240_seconds_left_when_it_is_sent() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    let mut connection = proxy.checkout().await.unwrap();
    proxy.upstream().clock.advance(TTL - 240);
    let clock = Arc::clone(&proxy.upstream().clock);
    let mut link = Link::new(proxy.upstream(), &*clock, &mut connection);
    link.send(request(&chat(false)), OnLapse::Fail)
        .await
        .unwrap();
    proxy.upstream().clock.advance(1);
    let error = link
        .send(request(&chat(false)), OnLapse::Fail)
        .await
        .unwrap_err();
    assert!(matches!(error, ProxyError::Unavailable(_)), "{error}");
    assert_eq!(proxy.upstream().received(CHAT_COMPLETIONS).await.len(), 1);
}

#[tokio::test]
async fn a_re_attestation_that_has_lapsed_by_its_use_is_not_used() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    let mut connection = proxy.checkout().await.unwrap();
    proxy.upstream().clock.advance(TTL);
    proxy.upstream().attest_takes.store(TTL, Ordering::SeqCst);
    let clock = Arc::clone(&proxy.upstream().clock);
    let mut link = Link::new(proxy.upstream(), &*clock, &mut connection);
    let error = link.get(RECEIPT_PATH, Some("rp-test")).await.unwrap_err();
    assert!(matches!(error, ProxyError::Unavailable(_)), "{error}");
    assert_eq!(proxy.upstream().received(ATTESTATION).await.len(), 2);
    assert_eq!(proxy.upstream().received(RECEIPT_PATH).await.len(), 0);
    let error = link.recheck().await.unwrap_err();
    assert!(matches!(error, ProxyError::Unavailable(_)), "{error}");
    assert_eq!(proxy.upstream().received(ATTESTATION).await.len(), 3);
}

/// A gateway that serves one connection, answering each request in turn
/// with the next of `replies`, then closes it.
async fn scripted(replies: Vec<String>) -> std::net::SocketAddr {
    serve(replies, false).await
}

/// As [`scripted`], but the connection stays open, silent, after the last
/// reply.
async fn stalled_after(replies: Vec<String>) -> std::net::SocketAddr {
    serve(replies, true).await
}

async fn serve(replies: Vec<String>, stall: bool) -> std::net::SocketAddr {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = tokio::io::BufReader::new(socket);
        for reply in replies {
            let mut length = 0;
            loop {
                let mut line = String::new();
                if socket.read_line(&mut line).await.unwrap() == 0 {
                    return;
                }
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            socket.read_exact(&mut body).await.unwrap();
            socket.get_mut().write_all(reply.as_bytes()).await.unwrap();
        }
        if stall {
            std::future::pending::<()>().await;
        }
    });
    address
}

fn whole(headers: &str, body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 200 OK\r\n{headers}content-length: {length}\r\n\r\n{body}")
}

fn cut_off(body: &str) -> String {
    let length = body.len() + 50;
    format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n{body}")
}

/// A reply framed only by the connection closing after it.
fn close_delimited(body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n{body}")
}

fn answer(stream: bool) -> (String, String) {
    if stream {
        let body = sse(&[&content("hi"), &usage(), "[DONE]"]);
        ("text/event-stream".to_owned(), body)
    } else {
        ("application/json".to_owned(), completion())
    }
}

#[tokio::test]
async fn evidence_cut_off_by_a_closing_connection_is_never_released() {
    for stream in [false, true] {
        for cut_session in [false, true] {
            let (content_type, body) = answer(stream);
            let head = format!("content-type: {content_type}\r\nx-receipt-id: {RECEIPT}\r\n");
            let mut replies = vec![whole("", "{}"), whole(&head, &body)];
            if cut_session {
                replies.extend([whole("", "{}"), cut_off("{\"evidence")]);
            } else {
                replies.push(cut_off("{\"receipt"));
            }
            let mut proxy = proxy(Verdict::Verified, completed()).await;
            proxy.upstream_mut().address = Some(scripted(replies).await);
            let response = proxy.forward(request(&chat(stream))).await;
            let case = format!("stream={stream} cut_session={cut_session}");
            if stream {
                assert_eq!(response.status(), StatusCode::OK, "{case}");
                let (delivered, aborted) = delivered(response).await;
                assert!(aborted, "{case}");
                assert!(!delivered.contains("[DONE]"), "{case}");
                assert!(!delivered.contains("completion_tokens"), "{case}");
            } else {
                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{case}");
                assert!(!text(response).await.contains("secret answer"), "{case}");
            }
            assert_eq!(proxy.upstream().opened(), 1, "{case}");
        }
    }
}

#[tokio::test]
async fn a_close_after_complete_evidence_releases_the_verified_response() {
    for stream in [false, true] {
        for cached in [false, true] {
            let (_, body) = answer(stream);
            let reply = if stream { streamed().1 } else { completed() };
            let proxy = proxy(Verdict::Verified, reply).await;
            let closing = ResponseTemplate::new(200)
                .insert_header("connection", "close")
                .set_body_string("{}");
            if cached {
                proxy
                    .upstream()
                    .session_cached
                    .store(true, Ordering::SeqCst);
                receipt_answers(&proxy, closing, 1).await;
            } else {
                Mock::given(path(SESSION_PATH))
                    .respond_with(closing)
                    .with_priority(1)
                    .mount(&proxy.upstream().server)
                    .await;
            }
            let response = proxy.forward(request(&chat(stream))).await;
            let case = format!("stream={stream} cached={cached}");
            assert_eq!(response.status(), StatusCode::OK, "{case}");
            if stream {
                let (delivered, aborted) = delivered(response).await;
                assert!(!aborted, "{case}");
                assert_eq!(delivered, body, "{case}");
            } else {
                assert_eq!(text(response).await, body, "{case}");
            }
            let sessions = proxy.upstream().received(SESSION_PATH).await.len();
            assert_eq!(sessions, usize::from(!cached), "{case}");
        }
    }
}

#[tokio::test]
async fn inference_past_its_budget_is_unavailable_and_never_verified() {
    let mut setup = Setup::new(
        Verdict::Verified,
        completed().set_delay(Duration::from_secs(5)),
    );
    setup.inference_budget = Duration::from_millis(300);
    let proxy = setup.build().await;
    let started = std::time::Instant::now();
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(proxy.upstream().checked(), 0);

    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nx-receipt-id: {RECEIPT}\r\n\
         content-length: 100000\r\n\r\n{}",
        sse(&[&content("hi")])
    );
    let mut setup = Setup::new(Verdict::Verified, completed());
    setup.inference_budget = Duration::from_millis(300);
    let mut proxy = setup.build().await;
    proxy.upstream_mut().address = Some(stalled_after(vec![whole("", "{}"), head]).await);
    let started = std::time::Instant::now();
    let response = proxy.forward(request(&chat(true))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let (delivered, aborted) = delivered(response).await;
    assert!(aborted);
    assert_eq!(delivered, sse(&[&content("hi")]));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(proxy.upstream().checked(), 0);
}

#[tokio::test]
async fn an_attestation_that_would_lapse_during_verification_is_renewed_before_the_receipt() {
    let proxy = proxy(Verdict::Verified, completed()).await;
    proxy
        .upstream()
        .before_receipt
        .store(TTL - 30, Ordering::SeqCst);
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let log = proxy.upstream().log().await;
    let expected = [
        (ATTESTATION.to_owned(), false),
        (CHAT_COMPLETIONS.to_owned(), true),
        (ATTESTATION.to_owned(), false),
        (RECEIPT_PATH.to_owned(), true),
        (SESSION_PATH.to_owned(), false),
    ];
    assert_eq!(log, expected);
}

#[tokio::test]
async fn a_caller_that_stops_reading_past_the_budget_gets_no_verified_tail() {
    let (_, reply) = streamed();
    let mut setup = Setup::new(Verdict::Verified, reply);
    setup.inference_budget = Duration::from_millis(300);
    let proxy = setup.build().await;
    let response = proxy.forward(request(&chat(true))).await;
    assert_eq!(response.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (delivered, abort) = delivered_until(response).await;
    assert_eq!(
        abort,
        Some(("gm_redpill_attestation_unavailable", Outcome::Unavailable))
    );
    assert!(!delivered.contains("[DONE]") && !delivered.contains("completion_tokens"));
    assert_eq!(proxy.upstream().checked(), 0);
}

#[tokio::test]
async fn a_malformed_or_cut_off_stream_aborts_with_its_own_kind() {
    let malformed = sse(&[&content("hi"), "{not json", &usage(), "[DONE]"]);
    let bad = proxy(
        Verdict::Verified,
        receipted("text/event-stream", &malformed),
    )
    .await;
    let (_, abort) = delivered_until(bad.forward(request(&chat(true))).await).await;
    assert_eq!(
        abort,
        Some(("gm_redpill_stream_malformed", Outcome::Rejected))
    );
    assert_eq!(bad.upstream().checked(), 0);

    let head = format!("content-type: text/event-stream\r\nx-receipt-id: {RECEIPT}\r\n");
    let partial = sse(&[&content("hi")]);
    let length = partial.len() + 50;
    let cut = format!("HTTP/1.1 200 OK\r\n{head}content-length: {length}\r\n\r\n{partial}");
    let mut proxy = proxy(Verdict::Verified, completed()).await;
    proxy.upstream_mut().address = Some(scripted(vec![whole("", "{}"), cut]).await);
    let (delivered, abort) = delivered_until(proxy.forward(request(&chat(true))).await).await;
    assert_eq!(
        abort,
        Some(("gm_redpill_stream_transport", Outcome::Unavailable))
    );
    assert_eq!(delivered, partial);
    assert_eq!(proxy.upstream().checked(), 0);
}

#[tokio::test]
async fn a_connection_cancelled_while_it_attests_has_its_task_aborted() {
    use tokio::io::AsyncReadExt as _;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = vec![0; 65536];
        while socket.read(&mut buffer).await.is_ok_and(|read| read > 0) {}
    });
    let mut setup = Setup::new(Verdict::Verified, completed());
    setup.checkout_deadline = Duration::from_millis(300);
    let mut proxy = setup.build().await;
    proxy.upstream_mut().address = Some(address);
    proxy.upstream_mut().lingering_drivers = true;
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let drivers: Vec<_> = proxy.upstream().drivers.lock().unwrap().clone();
    assert_eq!(drivers.len(), 1);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !drivers[0].is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "the connection task outlived its cancelled attestation"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_close_after_complete_evidence_then_a_lapse_is_unavailable() {
    for stream in [false, true] {
        let reply = if stream { streamed().1 } else { completed() };
        let proxy = proxy(Verdict::Verified, reply).await;
        Mock::given(path(SESSION_PATH))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("connection", "close")
                    .set_body_string("{}"),
            )
            .with_priority(1)
            .mount(&proxy.upstream().server)
            .await;
        proxy.upstream().after_session.store(TTL, Ordering::SeqCst);
        let response = proxy.forward(request(&chat(stream))).await;
        let case = format!("stream={stream}");
        if stream {
            assert_eq!(response.status(), StatusCode::OK, "{case}");
            let (delivered, abort) = delivered_until(response).await;
            assert_eq!(
                abort,
                Some(("gm_redpill_attestation_unavailable", Outcome::Unavailable)),
                "{case}"
            );
            assert!(!delivered.contains("[DONE]"), "{case}");
        } else {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{case}");
            assert!(!text(response).await.contains("secret answer"), "{case}");
        }
        assert_eq!(
            proxy.upstream().received(SESSION_PATH).await.len(),
            1,
            "{case}"
        );
        assert_eq!(proxy.upstream().opened(), 1, "no reconnect: {case}");
    }
}

#[tokio::test]
async fn evidence_that_ends_at_a_close_inside_its_document_is_unavailable() {
    for cut_session in [false, true] {
        for document in ["{\"receipt", "{}"] {
            let head = format!("content-type: application/json\r\nx-receipt-id: {RECEIPT}\r\n");
            let mut replies = vec![whole("", "{}"), whole(&head, &completion())];
            if cut_session {
                replies.extend([whole("", "{}"), close_delimited(document)]);
            } else {
                replies.push(close_delimited(document));
            }
            let mut proxy = proxy(Verdict::Verified, completed()).await;
            proxy.upstream_mut().address = Some(scripted(replies).await);
            // The receipt's close leaves no connection for a session fetch.
            proxy
                .upstream()
                .session_cached
                .store(!cut_session, Ordering::SeqCst);
            let response = proxy.forward(request(&chat(false))).await;
            let case = format!("cut_session={cut_session} document={document}");
            if document == "{}" {
                assert_eq!(response.status(), StatusCode::OK, "{case}");
            } else {
                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{case}");
                assert!(!text(response).await.contains("secret answer"), "{case}");
            }
        }
    }
}

#[tokio::test]
async fn a_completion_that_is_not_billable_json_is_rejected_unverified() {
    for body in [
        "not json".to_owned(),
        json!({"error": {"message": "overloaded", "type": "server_error"}}).to_string(),
        json!({"model": MODEL, "choices": []}).to_string(),
        json!({"model": MODEL, "choices": [], "usage": {"prompt_tokens": 3}}).to_string(),
    ] {
        let proxy = proxy(Verdict::Verified, receipted("application/json", &body)).await;
        let response = proxy.forward(request(&chat(false))).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(proxy.upstream().checked(), 0, "{body}");
    }
}

#[tokio::test]
async fn a_completion_cut_off_at_a_close_is_unavailable() {
    let head = format!("content-type: application/json\r\nx-receipt-id: {RECEIPT}\r\n");
    let cut = format!("HTTP/1.1 200 OK\r\n{head}connection: close\r\n\r\n{{\"choices\":[");
    let mut proxy = proxy(Verdict::Verified, completed()).await;
    proxy.upstream_mut().address = Some(scripted(vec![whole("", "{}"), cut]).await);
    let response = proxy.forward(request(&chat(false))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(proxy.upstream().checked(), 0);
}
