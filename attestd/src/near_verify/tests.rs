#![expect(
    clippy::unwrap_used,
    reason = "test fixtures intentionally fail hard on malformed local values"
)]
#![expect(
    clippy::duration_suboptimal_units,
    reason = "retain pre-existing second-based durations outside this change"
)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::LazyLock;

use super::*;
use crate::attested_pool::MAX_IDLE_AGE;
use crate::near_verify::e2ee::tests::ModelSide;
use crate::near_verify::e2ee::FrameKind;
use crate::near_verify::request::report_request;
use crate::near_verify::response::tests::{completion, Upstream};
use axum::http::header::{ACCEPT_ENCODING, AUTHORIZATION, HOST, RETRY_AFTER};
use axum::http::Method;
use rustls::pki_types::{CertificateDer, ServerName};

const TEST_ROOT: &[u8] = include_bytes!("../../tests/fixtures/near/test_ca.der");
const TEST_LEAF: &[u8] = include_bytes!("../../tests/fixtures/near/test_leaf.der");
const TEST_KEY: &[u8] = include_bytes!("../../tests/fixtures/near/test_leaf_key.pk8");
const REPORT: &[u8] = include_bytes!("../../tests/fixtures/near/qwen3.8-27b-report.json");
const CHAT: NearTarget = TARGETS[1];
const IMAGES: NearTarget = TARGETS[2];
const BEARER: &str = "Bearer near-account-key";
const PROMPT: &str = "the buyer's private prompt";
// Gateway quote, then two replicas each with a TDX and a compose-manager quote.
const FULL_QUOTE_CHECKS: usize = 5;
const REPLICAS: usize = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum EvidenceFault {
    #[default]
    None,
    TlsKey,
    Nonce,
    GatewayReportData,
    NoReplicas,
    ReportData,
    ModelName,
    ComposeManager,
    MissingManagerStart,
    UnlistedManagerImage,
    Quote,
    GpuNonce,
    GpuVerdict,
    FirstReplicaOwnKey,
    SecondReplicaKeyUnbound,
    SecondReplicaFailsSameKey,
    SecondReplicaOwnKey,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Reply {
    #[default]
    Sealed,
    Plaintext,
    OtherModel,
    Tampered,
    CutStream,
    Abort,
    /// An authenticated abort as the first event, with this `code`.
    AbortFirst(Option<u16>),
    Status(StatusCode, &'static str),
    RateLimited(&'static str),
    Fail,
    Stall,
    Incomplete,
    BodyError,
    HeldOpen,
}

#[derive(Clone, Copy, Default)]
enum ReceiptReply {
    #[default]
    Matching,
    OtherRequest,
    OtherCompletion,
    Disconnected,
    OtherSigner,
}

struct LocalServerState {
    model: ModelSide,
    attestations: AtomicUsize,
    gateway_only: AtomicUsize,
    quote_checks: AtomicUsize,
    gpu_checks: AtomicUsize,
    inferences: AtomicUsize,
    receipts: AtomicUsize,
    completed_drivers: AtomicUsize,
    fail_attestation: AtomicBool,
    closes_after_attestation: AtomicBool,
    /// Date the leased file's deployment within its lease window.
    redeployed: AtomicBool,
    receipt_reply: Mutex<ReceiptReply>,
    closes_before_inference: Mutex<usize>,
    advance_before_inference: Mutex<Duration>,
    gpu_verdict_lifetime: Mutex<Duration>,
    quote_lifetime: Mutex<Duration>,
    /// The bytes of the latest inference response, as sent.
    answered: Arc<Mutex<Vec<u8>>>,
    revoke_before_inference: Mutex<Option<RevokedKeys>>,
    forget_before_inference: Mutex<Option<NearVerifier>>,
    attestation_delay: Mutex<Duration>,
    fault: Mutex<EvidenceFault>,
    replies: Mutex<VecDeque<Reply>>,
    sent_keys: Mutex<Vec<String>>,
    outers: Mutex<Vec<Vec<u8>>>,
    inners: Mutex<Vec<Value>>,
    peers: Mutex<Vec<Option<IpAddr>>>,
    drivers: Mutex<Vec<tokio::task::AbortHandle>>,
    servers: Mutex<Vec<tokio::task::AbortHandle>>,
    served_certificate: Mutex<(&'static [u8], &'static [u8])>,
}

impl Default for LocalServerState {
    fn default() -> Self {
        Self {
            model: ModelSide::new(7),
            attestations: AtomicUsize::default(),
            gateway_only: AtomicUsize::default(),
            quote_checks: AtomicUsize::default(),
            gpu_checks: AtomicUsize::default(),
            inferences: AtomicUsize::default(),
            receipts: AtomicUsize::default(),
            completed_drivers: AtomicUsize::default(),
            fail_attestation: AtomicBool::default(),
            closes_after_attestation: AtomicBool::default(),
            redeployed: AtomicBool::default(),
            receipt_reply: Mutex::default(),
            closes_before_inference: Mutex::default(),
            advance_before_inference: Mutex::default(),
            gpu_verdict_lifetime: Mutex::new(Duration::from_secs(3600)),
            quote_lifetime: Mutex::new(Duration::from_secs(86_400)),
            answered: Arc::default(),
            revoke_before_inference: Mutex::default(),
            forget_before_inference: Mutex::default(),
            attestation_delay: Mutex::default(),
            fault: Mutex::default(),
            replies: Mutex::default(),
            sent_keys: Mutex::default(),
            outers: Mutex::default(),
            inners: Mutex::default(),
            peers: Mutex::default(),
            drivers: Mutex::default(),
            servers: Mutex::default(),
            served_certificate: Mutex::new((TEST_LEAF, TEST_KEY)),
        }
    }
}

fn check_gateway_headers(headers: &HeaderMap) {
    assert_eq!(headers[HOST], GATEWAY_HOST);
    assert!(!headers.contains_key(SELECTOR_HEADER));
    assert_eq!(headers["x-no-aliasing"], "true");
}

type Served = std::io::Result<Response<Body>>;

impl LocalServerState {
    fn count(counter: &AtomicUsize) -> usize {
        counter.load(Ordering::SeqCst)
    }

    fn fault(&self) -> EvidenceFault {
        *self.fault.lock().unwrap()
    }

    fn reply_next(&self, reply: Reply) {
        self.replies.lock().unwrap().push_back(reply);
    }

    async fn respond(
        &self,
        request: Request<hyper::body::Incoming>,
        attested: &AtomicBool,
    ) -> Served {
        check_gateway_headers(request.headers());
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or_default().to_owned();
        if path == "/v1/attestation/report" {
            assert!(!request.headers().contains_key(AUTHORIZATION));
            return self.attest(&query, attested).await;
        }
        assert!(attested.load(Ordering::SeqCst), "{path} before attestation");
        assert_eq!(request.headers()[AUTHORIZATION], BEARER);
        if path.starts_with("/v1/signature/") {
            return Ok(self.receipt(&query));
        }
        self.serve_inference(request, &path).await
    }

    async fn serve_inference(&self, request: Request<hyper::body::Incoming>, path: &str) -> Served {
        let path = match path {
            CHAT_COMPLETIONS => CHAT_COMPLETIONS,
            IMAGES_GENERATIONS => IMAGES_GENERATIONS,
            other => unreachable!("unexpected path {other}"),
        };
        self.infer(request, path).await
    }

    async fn attest(&self, query: &str, attested: &AtomicBool) -> Served {
        self.attestations.fetch_add(1, Ordering::SeqCst);
        if self.fail_attestation.load(Ordering::SeqCst) {
            return Ok(status_response(StatusCode::BAD_GATEWAY, ""));
        }
        let delay = *self.attestation_delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        attested.store(true, Ordering::SeqCst);
        Ok(Response::new(Body::from(evidence_body(self, query))))
    }

    fn receipt(&self, query: &str) -> Response<Body> {
        self.receipts.fetch_add(1, Ordering::SeqCst);
        assert_eq!(query_value(query, "signing_algo"), "ed25519");
        let outer = self.outers.lock().unwrap().last().unwrap().clone();
        let mut request_hash: [u8; 32] = Sha256::digest(&outer).into();
        let mut response_hash: [u8; 32] = Sha256::digest(&*self.answered.lock().unwrap()).into();
        let reply = *self.receipt_reply.lock().unwrap();
        let other = ModelSide::new(8);
        let signer = match reply {
            ReceiptReply::Matching => &self.model,
            ReceiptReply::OtherRequest => {
                request_hash[0] ^= 1;
                &self.model
            }
            ReceiptReply::OtherCompletion => {
                request_hash[0] ^= 1;
                response_hash[0] ^= 1;
                &self.model
            }
            ReceiptReply::Disconnected => {
                let body = r#"{"error_code":"STREAM_DISCONNECTED"}"#;
                return Response::new(Body::from(body));
            }
            ReceiptReply::OtherSigner => &other,
        };
        let model = query_value(query, "model");
        let text = format!(
            "{model}:{}:{}",
            hex::encode(request_hash),
            hex::encode(response_hash)
        );
        let receipt = serde_json::json!({
            "text": text,
            "signature": signer.sign(&text),
            "signing_address": self.model.key().hex(),
            "signing_algo": "ed25519",
            "signature_kind": "provider_tee",
        });
        Response::new(Body::from(receipt.to_string()))
    }

    async fn infer(&self, request: Request<hyper::body::Incoming>, path: &'static str) -> Served {
        let headers = request.headers().clone();
        assert_eq!(headers["x-encryption-version"], "4");
        assert_eq!(headers["x-signing-algo"], "ed25519");
        assert_eq!(headers[ACCEPT_ENCODING], "identity");
        let sent_key = headers["x-model-pub-key"].to_str().unwrap().to_owned();
        self.sent_keys.lock().unwrap().push(sent_key);
        self.inferences.fetch_add(1, Ordering::SeqCst);
        let reply = self.replies.lock().unwrap().pop_front().unwrap_or_default();
        match reply {
            Reply::Fail => return Err(std::io::Error::other("local inference failed")),
            Reply::Stall => std::future::pending::<()>().await,
            Reply::Status(status, body) => return Ok(status_response(status, body)),
            Reply::RateLimited(retry_after) => {
                let mut response =
                    status_response(StatusCode::TOO_MANY_REQUESTS, r#"{"error":"near says"}"#);
                response
                    .headers_mut()
                    .insert(RETRY_AFTER, HeaderValue::from_static(retry_after));
                return Ok(response);
            }
            _ => {}
        }
        let outer = request
            .into_body()
            .collect()
            .await
            .map_err(|_| std::io::Error::other("local request body failed"))?
            .to_bytes()
            .to_vec();
        let reply_key = headers["x-client-pub-key"].to_str().unwrap();
        let opened = self
            .model
            .open(&outer, path, reply_key, tee_evidence::unix_now().unwrap())
            .unwrap();
        self.outers.lock().unwrap().push(outer);
        self.inners.lock().unwrap().push(opened.inner.clone());
        let response = if opened.inner["stream"] == true {
            stream_reply(Upstream::new(opened), reply)
        } else {
            let payload = if path == CHAT_COMPLETIONS {
                completion()
            } else {
                image()
            };
            complete_reply(&opened, &payload, reply)
        };
        let mut response = self.recorded(response);
        response
            .headers_mut()
            .insert("inference-id", HeaderValue::from_static(BILLING_ID));
        response
            .headers_mut()
            .insert("x-request-id", HeaderValue::from_static("transport-only"));
        Ok(response)
    }

    fn recorded(&self, response: Response<Body>) -> Response<Body> {
        let answered = Arc::clone(&self.answered);
        answered.lock().unwrap().clear();
        response.map(|body| {
            Body::from_stream(body.into_data_stream().inspect_ok(move |chunk| {
                answered.lock().unwrap().extend_from_slice(chunk);
            }))
        })
    }

    fn record_server(&self, server: &tokio::task::JoinHandle<()>) {
        self.servers.lock().unwrap().push(server.abort_handle());
    }

    async fn close_latest_peer(&self) {
        let server = self.servers.lock().unwrap().last().unwrap().clone();
        let driver = self.drivers.lock().unwrap().last().unwrap().clone();
        server.abort();
        timeout(Duration::from_secs(1), async {
            while !driver.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

fn status_response(status: StatusCode, body: &'static str) -> Response<Body> {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
}

fn image() -> Value {
    serde_json::json!({"created": 1, "data": [{"b64_json": "aW1hZ2U="}]})
}

fn complete_reply(
    opened: &e2ee::tests::OpenedRequest,
    payload: &Value,
    reply: Reply,
) -> Response<Body> {
    let mut payload = payload.clone();
    if reply == Reply::OtherModel {
        payload["model"] = Value::from("z-ai/glm-5.2");
    }
    let mut frame = opened.seal(&payload, FrameKind::Response, 0, true);
    if reply == Reply::Tampered {
        let last = frame.pop().unwrap();
        frame.push(if last == '0' { '1' } else { '0' });
    }
    let outer =
        serde_json::json!({"id": "outer", "model": CHAT.model, "encrypted_response": frame});
    let body = match reply {
        Reply::Plaintext => payload.to_string(),
        Reply::Incomplete | Reply::BodyError => return partial_body(reply, b"{\"id\":"),
        _ => outer.to_string(),
    };
    Response::new(Body::from(body))
}

fn stream_reply(mut upstream: Upstream, reply: Reply) -> Response<Body> {
    let events = match reply {
        Reply::CutStream => {
            let content = upstream.event(&response::tests::content("Hel", 11));
            let usage = upstream.event(&response::tests::usage_chunk(11));
            vec![content, usage]
        }
        Reply::Abort => vec![
            upstream.event(&response::tests::content("Hel", 11)),
            upstream.abort(),
        ],
        Reply::AbortFirst(code) => vec![upstream.abort_with(&serde_json::json!(code))],
        Reply::Plaintext => vec![format!("data: {}\n\n", response::tests::content("Hel", 11))],
        Reply::Incomplete | Reply::BodyError => {
            let first = upstream.event(&response::tests::content("Hel", 11));
            return partial_body(reply, first.as_bytes());
        }
        _ => upstream.happy(),
    };
    let chunks = events
        .into_iter()
        .map(|event| Ok::<_, std::io::Error>(Bytes::from(event)));
    if reply == Reply::HeldOpen {
        let held = futures_util::stream::pending();
        return Response::new(Body::from_stream(
            futures_util::stream::iter(chunks).chain(held),
        ));
    }
    Response::new(Body::from_stream(futures_util::stream::iter(chunks)))
}

fn partial_body(reply: Reply, first: &[u8]) -> Response<Body> {
    let first = Bytes::copy_from_slice(first);
    let fail = reply == Reply::BodyError;
    let chunks = futures_util::stream::iter([Ok::<_, std::io::Error>(first)]).chain(
        futures_util::stream::once(async move {
            if fail {
                tokio::time::sleep(Duration::from_millis(1)).await;
                Err(std::io::Error::other("local response body failed"))
            } else {
                std::future::pending().await
            }
        }),
    );
    Response::new(Body::from_stream(chunks))
}

fn query_value<'a>(query: &'a str, name: &str) -> &'a str {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        .unwrap()
}

fn binding(key_hex: &str, tls: &[u8], nonce: &[u8; 32]) -> Vec<u8> {
    let mut binding = Sha256::new();
    binding.update(hex::decode(key_hex).unwrap());
    binding.update(tls);
    [binding.finalize().as_slice(), nonce].concat()
}

// The fixture's real quotes keep every measured register; only the report
// data is rebound to this run's nonce, keys and TLS identity (see quote_fields).
fn requote(quote: &Value, report_data: &[u8]) -> Value {
    Value::from(format!(
        "{}{}",
        quote.as_str().unwrap(),
        hex::encode(report_data)
    ))
}

fn evidence_body(state: &LocalServerState, query: &str) -> Vec<u8> {
    let model = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("model="));
    assert_eq!(query_value(query, "provider"), "near");
    assert_eq!(query_value(query, "include_tls_fingerprint"), "true");
    let nonce: [u8; 32] = hex::decode(query_value(query, "nonce"))
        .unwrap()
        .try_into()
        .unwrap();
    let fault = state.fault();
    let mut report: Value = serde_json::from_slice(REPORT).unwrap();
    rebind_gateway(&mut report["gateway_attestation"], nonce, fault);
    let Some(model) = model else {
        state.gateway_only.fetch_add(1, Ordering::SeqCst);
        report.as_object_mut().unwrap().remove("model_attestations");
        return serde_json::to_vec(&report).unwrap();
    };
    if fault == EvidenceFault::NoReplicas {
        report["model_attestations"] = serde_json::json!([]);
        return serde_json::to_vec(&report).unwrap();
    }
    let key = state.model.key().hex();
    let other = ModelSide::new(8).key().hex();
    for (index, replica) in report["model_attestations"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        let second = index == 1;
        let (presented, bound) = match (fault, second) {
            (EvidenceFault::SecondReplicaKeyUnbound, true) => (&other, &key),
            (EvidenceFault::FirstReplicaOwnKey, false)
            | (EvidenceFault::SecondReplicaOwnKey, true) => (&other, &other),
            _ => (&key, &key),
        };
        let broken = fault == EvidenceFault::ReportData
            || (second && fault == EvidenceFault::SecondReplicaFailsSameKey);
        if state.redeployed.load(Ordering::SeqCst) {
            redate_leased_file(replica);
        }
        if second && fault == EvidenceFault::UnlistedManagerImage {
            let start = &mut replica["compose_manager_attestation"]["actions"][0];
            assert_eq!(start["action"], "compose_manager_started");
            start["image"] = Value::from(UNLISTED_IMAGE);
        }
        if !second && fault == EvidenceFault::MissingManagerStart {
            let actions = replica["compose_manager_attestation"]["actions"]
                .as_array_mut()
                .unwrap();
            actions.retain(|action| action["action"] != "compose_manager_started");
            actions.push(serde_json::json!({
                "action": "compose_stage", "file": UNLISTED_FILE.0, "file_sha256": UNLISTED_FILE.1,
                "timestamp": chrono::Utc::now().to_rfc3339(),
            }));
        }
        rebind_replica(replica, model, (presented, bound, broken), &nonce, fault);
    }
    serde_json::to_vec(&report).unwrap()
}

fn redate_leased_file(replica: &mut Value) {
    let actions = replica["compose_manager_attestation"]["actions"]
        .as_array_mut()
        .unwrap();
    for action in actions {
        if action["file"] == UNLISTED_FILE.0 {
            action["timestamp"] = Value::from(chrono::Utc::now().to_rfc3339());
        }
    }
}

fn rebind_gateway(gateway: &mut Value, nonce: [u8; 32], fault: EvidenceFault) {
    let spki = tee_evidence::spki_sha256(TEST_LEAF).unwrap();
    gateway["request_nonce"] = Value::from(hex::encode(nonce));
    if fault == EvidenceFault::Nonce {
        gateway["request_nonce"] = Value::from(hex::encode([42; 32]));
    }
    let attested_spki = if fault == EvidenceFault::TlsKey {
        [42; 32]
    } else {
        spki
    };
    gateway["tls_cert_fingerprint"] = Value::from(hex::encode(attested_spki));
    let mut report_data = binding(gateway["signing_address"].as_str().unwrap(), &spki, &nonce);
    if fault == EvidenceFault::GatewayReportData {
        report_data[0] ^= 1;
    }
    gateway["intel_quote"] = requote(&gateway["intel_quote"], &report_data);
}

fn rebind_replica(
    replica: &mut Value,
    model: &str,
    (presented, bound, broken): (&str, &str, bool),
    nonce: &[u8; 32],
    fault: EvidenceFault,
) {
    let named = if fault == EvidenceFault::ModelName {
        "z-ai/glm-5.2"
    } else {
        model
    };
    replica["model_name"] = Value::from(named);
    replica["signing_public_key"] = Value::from(presented);
    replica["signing_address"] = Value::from(presented);
    replica["request_nonce"] = Value::from(hex::encode(nonce));
    let tls = hex::decode(replica["tls_cert_fingerprint"].as_str().unwrap()).unwrap();
    let mut report_data = binding(bound, &tls, nonce);
    if broken {
        report_data[0] ^= 1;
    }
    replica["intel_quote"] = requote(&replica["intel_quote"], &report_data);
    let mut gpu: Value = serde_json::from_str(replica["nvidia_payload"].as_str().unwrap()).unwrap();
    let gpu_nonce = if fault == EvidenceFault::GpuNonce {
        [42; 32]
    } else {
        *nonce
    };
    gpu["nonce"] = Value::from(hex::encode(gpu_nonce));
    replica["nvidia_payload"] = Value::from(gpu.to_string());
    let manager = &mut replica["compose_manager_attestation"];
    let actions = manager["actions"].as_array_mut().unwrap();
    actions
        .retain(|action| !UNREVIEWED_FILES.contains(&action["file"].as_str().unwrap_or_default()));
    let actions_hash = Sha256::digest(evidence::canonical_json(actions).unwrap());
    manager["actions_hash"] = Value::from(hex::encode(actions_hash));
    let report_data = [actions_hash.as_slice(), nonce].concat();
    manager["nonce"] = Value::from(hex::encode(nonce));
    manager["report_data"] = Value::from(hex::encode(&report_data));
    manager["quote"] = requote(&manager["quote"], &report_data);
    if fault == EvidenceFault::ComposeManager {
        manager["actions"][0]["file"] = Value::from("prod/other.yaml");
    }
}

#[derive(Default)]
pub(super) struct LocalConnectionFactory {
    state: Arc<LocalServerState>,
    alternate: Option<Arc<LocalServerState>>,
}

// TLS, nonces, evidence fetching, every identity and measurement check, E2EE
// and response handling run the production path. Only Intel's signature
// chain and the NVIDIA service are replaced, keeping these tests offline.
impl LocalConnectionFactory {
    pub(super) async fn before_inference(&self) {
        let close = {
            let mut remaining = self.state.closes_before_inference.lock().unwrap();
            let close = *remaining > 0;
            *remaining = remaining.saturating_sub(1);
            close
        };
        if close {
            self.state.close_latest_peer().await;
        }
        let advance = std::mem::take(&mut *self.state.advance_before_inference.lock().unwrap());
        if !advance.is_zero() {
            tokio::time::advance(advance).await;
        }
        let forgetting = self.state.forget_before_inference.lock().unwrap().take();
        if let Some(verifier) = forgetting {
            let cached = verifier.current_key(CHAT).await.unwrap();
            verifier.forget_key(CHAT, cached.generation);
        }
        let revoked = self.state.revoke_before_inference.lock().unwrap().take();
        if let Some(revoked) = revoked {
            revoked
                .lock()
                .unwrap()
                .insert(self.state.model.key().ed25519());
        }
    }

    pub(super) async fn after_attestation(&self) {
        if self
            .state
            .closes_after_attestation
            .swap(false, Ordering::SeqCst)
        {
            self.state.close_latest_peer().await;
        }
    }

    pub(super) async fn connect(
        &self,
        tls: &TlsConnector,
        ip: Option<IpAddr>,
        attempt: usize,
    ) -> Result<UpstreamConnection> {
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        self.state.peers.lock().unwrap().push(ip);
        let (leaf, key) = *self.state.served_certificate.lock().unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let state = if ip.is_none() && attempt % 2 == 1 {
            self.alternate.as_ref().unwrap_or(&self.state).clone()
        } else {
            self.state.clone()
        };
        let attested = Arc::new(AtomicBool::new(false));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let service = service_fn(move |request: Request<hyper::body::Incoming>| {
            let state = Arc::clone(&state);
            let attested = Arc::clone(&attested);
            async move { state.respond(request, &attested).await }
        });
        let server = tokio::spawn(async move {
            let Ok(server) = acceptor.accept(server).await else {
                return;
            };
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .await;
        });
        self.state.record_server(&server);
        let client = tls
            .connect(ServerName::try_from(GATEWAY_HOST)?, client)
            .await?;
        let leaf = client.get_ref().1.peer_certificates().unwrap()[0]
            .clone()
            .into_owned();
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .context("start local NEAR HTTP connection")?;
        let driver_state = Arc::clone(&self.state);
        let driver = tokio::spawn(async move {
            let result = connection.await;
            driver_state
                .completed_drivers
                .fetch_add(1, Ordering::SeqCst);
            result
        });
        self.state
            .drivers
            .lock()
            .unwrap()
            .push(driver.abort_handle());
        let peer = SocketAddr::new(ip.unwrap_or(IpAddr::from([127, 0, 0, 1])), 443);
        Ok(UpstreamConnection {
            sender,
            driver,
            leaf,
            peer,
        })
    }

    pub(super) fn quote_fields(&self, raw: &[u8]) -> Result<(QuoteFields, u64)> {
        self.state.quote_checks.fetch_add(1, Ordering::SeqCst);
        if self.state.fault() == EvidenceFault::Quote {
            bail!("local quote appraisal failed");
        }
        let (quote, report_data) = raw.split_at(raw.len() - 64);
        let mut fields = evidence::tests::quote_fields(&hex::encode(quote));
        fields.report_data = report_data.try_into()?;
        let lifetime = *self.state.quote_lifetime.lock().unwrap();
        Ok((fields, tee_evidence::unix_now()? + lifetime.as_secs()))
    }

    pub(super) fn gpu_verdict(&self, request: &Value) -> Result<u64> {
        self.state.gpu_checks.fetch_add(1, Ordering::SeqCst);
        anyhow::ensure!(request["arch"] == "HOPPER", "GPU request is not for HOPPER");
        if self.state.fault() == EvidenceFault::GpuVerdict {
            bail!("local GPU appraisal failed");
        }
        let lifetime = *self.state.gpu_verdict_lifetime.lock().unwrap();
        Ok(tee_evidence::unix_now()? + lifetime.as_secs())
    }
}

// The local gateway uses a reduced history to exercise model deployment changes.
const UNREVIEWED_FILES: [&str; 2] = [
    "prod/rotate-compose-manager-token.yaml",
    "prod/sage-pull.yaml",
];

// The captured TDs serve Qwen and stand in for every target here.
// The local model's key, seed 7, is pinned for every target.
static LOCAL_MODEL_KEYS: LazyLock<Vec<(&'static str, &'static str)>> = LazyLock::new(|| {
    let hex: &'static str = ModelSide::new(7).key().hex().leak();
    TARGETS.iter().map(|target| (target.model, hex)).collect()
});

/// The compose version removed from the local checkpoint policy for lease tests.
const UNLISTED_FILE: (&str, &str) = (
    "prod/qwen3.8-27b-sglang-tp1.yaml",
    "d6fa6c19cee16495a8cd155adff9efbe29d81019d3e0213a13fac32e98014dbe",
);

static LOCAL_DEPLOYMENTS: LazyLock<deployment::Allowlist> = LazyLock::new(|| {
    deployment::Allowlist::reviewed(&local_policy().to_string(), deployment::PolicyUse::Current)
        .unwrap()
});

static POLICY_WITHOUT_FIXTURE_VERSION: LazyLock<deployment::Allowlist> = LazyLock::new(|| {
    let mut file = local_policy();
    file["versions"][UNLISTED_FILE.0]
        .as_object_mut()
        .unwrap()
        .remove(UNLISTED_FILE.1)
        .unwrap();
    deployment::Allowlist::reviewed(&file.to_string(), deployment::PolicyUse::Current).unwrap()
});

fn local_policy() -> Value {
    const QWEN: &str = "Qwen/Qwen3.8-27B";
    // Use the current policy fixture with both captured manager images pinned.
    let mut file: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/near/glm-holders-policy.json"
    ))
    .unwrap();
    // Keep each target's reviewed holders when adapting the captured Qwen deployments.
    let targets = file["targets"].clone();
    for version in file["versions"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .flat_map(|shas| shas.as_object_mut().unwrap().values_mut())
    {
        if version["serving"].get(QWEN).is_none() {
            continue;
        }
        for target in TARGETS {
            let holders = &targets[target.model]["key_holders"];
            version["serving"][target.model] = holders.clone();
            let services = version["services"].as_array_mut().unwrap();
            for holder in holders.as_array().unwrap() {
                if !services.contains(holder) {
                    services.push(holder.clone());
                }
            }
        }
    }
    file
}

fn local_verifier() -> (NearVerifier, Arc<LocalServerState>) {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(TEST_ROOT)).unwrap();
    verifier_trusting(roots)
}

fn verifier_trusting(roots: RootCertStore) -> (NearVerifier, Arc<LocalServerState>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let factory = Arc::new(LocalConnectionFactory::default());
    let state = Arc::clone(&factory.state);
    let mut verifier = NearVerifier::with_roots(roots).unwrap();
    verifier.test_factory = Some(factory);
    verifier.checkpoints =
        Arc::new(checkpoint::Reader::with_fixture_policy(&LOCAL_DEPLOYMENTS).unwrap());
    verifier.model_keys = &LOCAL_MODEL_KEYS;
    verifier.receipt_delays = &[];
    (verifier, state)
}

fn buyer_body(target: NearTarget, stream: bool) -> Value {
    if target.chat() {
        serde_json::json!({
            "model": target.model,
            "messages": [{"role": "system", "content": "be brief"}, {"role": "user", "content": PROMPT}],
            "stream": stream,
            "stream_options": {"include_usage": true},
        })
    } else {
        serde_json::json!({"model": target.model, "prompt": PROMPT, "response_format": "b64_json"})
    }
}

fn request_with(target: NearTarget, body: &Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(target.path)
        .header(SELECTOR_HEADER, target.model)
        .header(AUTHORIZATION, BEARER)
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn inference_request(target: NearTarget) -> Request<Body> {
    request_with(target, &buyer_body(target, false))
}

const BILLING_ID: &str = "01a2743f-4e2c-701a-8b10-48ddc649b6d9";

#[test]
fn billing_correlation_requires_one_provider_uuid() {
    let mut headers = HeaderMap::new();
    headers.insert("x-request-id", HeaderValue::from_static(BILLING_ID));
    assert!(billing_request_id(&headers).is_none());
    headers.insert("inference-id", HeaderValue::from_static("not-a-uuid"));
    assert!(billing_request_id(&headers).is_none());
    headers.insert("inference-id", HeaderValue::from_static(BILLING_ID));
    headers.append("inference-id", HeaderValue::from_static(BILLING_ID));
    assert!(billing_request_id(&headers).is_none());
}

async fn complete_inference(verifier: &NearVerifier, target: NearTarget) {
    let response = verifier.forward(inference_request(target)).await;
    let (parts, body) = response.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    assert_eq!(
        parts.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(parts.headers["request-id"], BILLING_ID);
    let expected = if target.chat() { completion() } else { image() };
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
}

async fn failure(verifier: &NearVerifier, request: Request<Body>) -> (StatusCode, String) {
    let response = verifier.forward(request).await;
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

async fn first_driver_stopped(state: &LocalServerState) {
    let driver = state.drivers.lock().unwrap()[0].clone();
    timeout(Duration::from_secs(1), async {
        while !driver.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_chat_is_sealed_to_the_attested_key_and_only_its_decryption_returns() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    assert_eq!(*state.sent_keys.lock().unwrap(), [state.model.key().hex()]);
    assert_eq!(state.inners.lock().unwrap()[0], buyer_body(CHAT, false));
    let outer = state.outers.lock().unwrap()[0].clone();
    assert!(!String::from_utf8(outer).unwrap().contains("private prompt"));
    assert_eq!(LocalServerState::count(&state.attestations), 1);
    assert_eq!(
        LocalServerState::count(&state.quote_checks),
        FULL_QUOTE_CHECKS
    );
    assert_eq!(LocalServerState::count(&state.gpu_checks), REPLICAS);
}

#[tokio::test]
async fn a_streamed_chat_releases_decrypted_events_then_usage_and_done() {
    let (verifier, state) = local_verifier();
    let response = verifier
        .forward(request_with(CHAT, &buyer_body(CHAT, true)))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CONTENT_TYPE], "text/event-stream");
    assert_eq!(response.headers()["request-id"], BILLING_ID);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        text.contains("\"Hel\"") && text.ends_with("data: [DONE]\n\n"),
        "{text}"
    );
    assert!(!text.contains("encrypted_"), "{text}");
    assert_eq!(state.inners.lock().unwrap()[0]["stream"], true);
    assert_eq!(verifier.idle_connections(CHAT), 1);
}

#[tokio::test]
async fn an_image_generation_is_sealed_without_a_stream_flag() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, IMAGES).await;
    let outer: Value = serde_json::from_slice(&state.outers.lock().unwrap()[0]).unwrap();
    assert_eq!(outer["model"], IMAGES.model);
    assert!(outer.get("stream").is_none());
    assert_eq!(state.inners.lock().unwrap()[0], buyer_body(IMAGES, false));
}

#[tokio::test]
async fn each_request_is_sealed_to_a_fresh_client_key() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    complete_inference(&verifier, CHAT).await;
    let outers = state.outers.lock().unwrap();
    let blob =
        |outer: &[u8]| serde_json::from_slice::<Value>(outer).unwrap()["encrypted_request"].clone();
    assert_ne!(blob(&outers[0]), blob(&outers[1]));
}

#[tokio::test]
async fn requests_that_are_not_exactly_one_target_are_refused_before_any_connection() {
    let (verifier, state) = local_verifier();
    let mut swapped = buyer_body(CHAT, false);
    swapped["model"] = Value::from("z-ai/glm-5.2");
    let mut image_stream = buyer_body(IMAGES, false);
    image_stream["stream"] = Value::Bool(true);
    let mut odd_stream = buyer_body(CHAT, false);
    odd_stream["stream"] = Value::from("yes");
    let requests = [
        request_with(CHAT, &swapped),
        request_with(IMAGES, &image_stream),
        request_with(CHAT, &odd_stream),
        request_with(CHAT, &Value::from("not an object")),
        Request::builder()
            .method(Method::POST)
            .uri(CHAT_COMPLETIONS)
            .header(SELECTOR_HEADER, CHAT.model)
            .header(AUTHORIZATION, BEARER)
            .body(Body::from(format!(
                "{{\"model\":\"z-ai/glm-5.2\",\"model\":\"{}\"}}",
                CHAT.model
            )))
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri(IMAGES_GENERATIONS)
            .header(SELECTOR_HEADER, CHAT.model)
            .header(AUTHORIZATION, BEARER)
            .body(Body::from(buyer_body(CHAT, false).to_string()))
            .unwrap(),
        Request::builder()
            .method(Method::GET)
            .uri(CHAT_COMPLETIONS)
            .header(SELECTOR_HEADER, CHAT.model)
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri(CHAT_COMPLETIONS)
            .header(SELECTOR_HEADER, CHAT.model)
            .header(SELECTOR_HEADER, TARGETS[0].model)
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri(CHAT_COMPLETIONS)
            .header(SELECTOR_HEADER, "openai/gpt-oss-120b")
            .body(Body::empty())
            .unwrap(),
    ];
    for request in requests {
        let (status, body) = failure(&verifier, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let mut unauthenticated = inference_request(CHAT);
    unauthenticated.headers_mut().remove(AUTHORIZATION);
    let (status, body) = failure(&verifier, unauthenticated).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(crate::gateway_contract::signals_drain(&body), "{body}");
    assert_eq!(LocalServerState::count(&state.attestations), 0);
}

#[tokio::test]
async fn a_failed_request_body_is_refused_before_any_connection() {
    let (verifier, state) = local_verifier();
    let mut request = inference_request(CHAT);
    *request.body_mut() = Body::from_stream(futures_util::stream::iter([
        Ok(Bytes::from_static(b"{\"model\":")),
        Err(std::io::Error::other("caller disconnected")),
    ]));
    let (status, _) = failure(&verifier, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(LocalServerState::count(&state.attestations), 0);
}

#[tokio::test]
async fn plaintext_tampered_or_swapped_responses_fail_closed() {
    for reply in [Reply::Plaintext, Reply::Tampered, Reply::OtherModel] {
        let (verifier, state) = local_verifier();
        state.reply_next(reply);
        let (status, body) = failure(&verifier, inference_request(CHAT)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{reply:?}");
        assert!(
            body.contains("gm_near_response_rejected"),
            "{reply:?}: {body}"
        );
        assert!(!body.contains("\"hi\""), "{reply:?}: {body}");
        assert_eq!(verifier.idle_connections(CHAT), 0, "{reply:?} retired");
    }
}

#[tokio::test]
async fn a_stream_that_is_cut_downgraded_or_aborted_errors_without_usage() {
    for reply in [Reply::CutStream, Reply::Abort] {
        let (verifier, state) = local_verifier();
        state.reply_next(reply);
        let response = verifier
            .forward(request_with(CHAT, &buyer_body(CHAT, true)))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let mut released = Vec::new();
        let mut failed = false;
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(frame) => released.extend(frame.into_data().unwrap()),
                Err(_) => failed = true,
            }
        }
        assert!(failed, "{reply:?}");
        let released = String::from_utf8(released).unwrap();
        assert!(
            !released.contains("usage") && !released.contains("[DONE]"),
            "{released}"
        );
        assert_eq!(verifier.idle_connections(CHAT), 0, "{reply:?} retired");
    }
}

#[tokio::test]
async fn a_stream_failing_before_any_output_is_an_http_error() {
    for (reply, status) in [
        (Reply::AbortFirst(Some(400)), StatusCode::BAD_REQUEST),
        (
            Reply::AbortFirst(Some(503)),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (Reply::AbortFirst(Some(401)), StatusCode::BAD_GATEWAY),
        (Reply::AbortFirst(None), StatusCode::BAD_GATEWAY),
        (Reply::Plaintext, StatusCode::BAD_GATEWAY),
    ] {
        let (verifier, state) = local_verifier();
        state.reply_next(reply);
        let (answered, text) =
            failure(&verifier, request_with(CHAT, &buyer_body(CHAT, true))).await;
        assert_eq!(answered, status, "{reply:?}: {text}");
        assert!(!text.contains("Upstream request failed"), "{text}");
        assert!(
            !crate::gateway_contract::gateway_reads_drain(answered, &text),
            "{text}"
        );
        assert_eq!(verifier.idle_connections(CHAT), 0, "{reply:?} retired");
    }
}

#[tokio::test]
async fn account_statuses_pass_through_as_a_worker_account_failure() {
    let (verifier, state) = local_verifier();
    state.reply_next(Reply::Status(
        StatusCode::PAYMENT_REQUIRED,
        "{\"error\":\"pay\"}",
    ));
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert!(crate::gateway_contract::signals_drain(&body), "{body}");
    assert!(!body.contains("pay\""), "{body}");
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 1);
}

#[tokio::test]
async fn a_retired_model_key_is_reverified_before_the_next_request() {
    let (verifier, state) = local_verifier();
    state.reply_next(Reply::Status(
        StatusCode::MISDIRECTED_REQUEST,
        "{\"error\":{\"message\":\"The encryption key is no longer valid.\"}}",
    ));
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("gm_near_stale_model_key"), "{body}");
    assert!(
        !crate::gateway_contract::gateway_reads_drain(status, &body),
        "{body}"
    );
    assert_eq!(
        LocalServerState::count(&state.inferences),
        1,
        "not replayed"
    );
    complete_inference(&verifier, CHAT).await;
    assert_eq!(
        state.drivers.lock().unwrap().len(),
        1,
        "refreshed on the pooled connection"
    );
    assert_eq!(LocalServerState::count(&state.attestations), 2);
    assert_eq!(LocalServerState::count(&state.gpu_checks), 2 * REPLICAS);
    assert_eq!(LocalServerState::count(&state.inferences), 2);
}

#[tokio::test(start_paused = true)]
async fn rejected_evidence_never_carries_inference_or_enters_the_pool() {
    for fault in [
        EvidenceFault::TlsKey,
        EvidenceFault::Nonce,
        EvidenceFault::GatewayReportData,
        EvidenceFault::ReportData,
        EvidenceFault::ModelName,
        EvidenceFault::ComposeManager,
        EvidenceFault::Quote,
        EvidenceFault::GpuNonce,
        EvidenceFault::GpuVerdict,
        EvidenceFault::SecondReplicaFailsSameKey,
    ] {
        let (verifier, state) = local_verifier();
        *state.fault.lock().unwrap() = fault;
        let (status, body) = failure(&verifier, inference_request(CHAT)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{fault:?}");
        assert!(
            body.contains("gm_near_attestation_failed"),
            "{fault:?}: {body}"
        );
        // A failed replica verification is not repeated within the backoff;
        // a failed gateway check is retried.
        let gateway_fault = matches!(
            fault,
            EvidenceFault::TlsKey
                | EvidenceFault::Nonce
                | EvidenceFault::GatewayReportData
                | EvidenceFault::Quote
        );
        let attempts = if gateway_fault {
            upstream_proxy::ATTESTATION_ATTEMPTS
        } else {
            1
        };
        assert_eq!(
            LocalServerState::count(&state.attestations),
            attempts,
            "{fault:?}"
        );
        assert_eq!(LocalServerState::count(&state.inferences), 0, "{fault:?}");
        assert_eq!(verifier.idle_connections(CHAT), 0);
        first_driver_stopped(&state).await;
        *state.fault.lock().unwrap() = EvidenceFault::None;
        tokio::time::advance(REFRESH_BACKOFF).await;
        complete_inference(&verifier, CHAT).await;
    }
}

#[tokio::test]
async fn a_key_only_an_unverified_replica_presents_is_never_used() {
    let (verifier, state) = local_verifier();
    *state.fault.lock().unwrap() = EvidenceFault::SecondReplicaKeyUnbound;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(*state.sent_keys.lock().unwrap(), [state.model.key().hex()]);
}

#[tokio::test]
async fn a_second_inference_reuses_the_connection_and_key() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 1);
    assert_eq!(
        LocalServerState::count(&state.quote_checks),
        FULL_QUOTE_CHECKS
    );
    assert_eq!(LocalServerState::count(&state.inferences), 2);
    assert_eq!(verifier.idle_connections(CHAT), 1);
}

#[tokio::test]
async fn a_new_connection_with_a_fresh_key_reattests_only_the_gateway() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    state.close_latest_peer().await;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 2);
    assert_eq!(
        LocalServerState::count(&state.quote_checks),
        FULL_QUOTE_CHECKS + 1
    );
    assert_eq!(LocalServerState::count(&state.gpu_checks), REPLICAS);
}

#[tokio::test]
async fn each_target_uses_its_own_pool_and_key() {
    let (verifier, state) = local_verifier();
    for target in [CHAT, IMAGES, CHAT, IMAGES] {
        complete_inference(&verifier, target).await;
    }
    assert_eq!(LocalServerState::count(&state.attestations), 2);
    assert_eq!(LocalServerState::count(&state.gpu_checks), 2 * REPLICAS);
    assert_eq!(verifier.idle_connections(CHAT), 1);
    assert_eq!(verifier.idle_connections(IMAGES), 1);
}

#[tokio::test(start_paused = true)]
async fn an_expired_connection_and_key_are_reverified_before_inference() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    let interval = Duration::from_secs(60);
    for _ in 1..MAX_AGE.as_secs() / interval.as_secs() {
        tokio::time::advance(interval).await;
        complete_inference(&verifier, CHAT).await;
        assert_eq!(LocalServerState::count(&state.attestations), 1);
    }
    tokio::time::advance(interval).await;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 2);
    assert_eq!(LocalServerState::count(&state.gpu_checks), 2 * REPLICAS);
    assert_eq!(LocalServerState::count(&state.inferences), 11);
}

#[tokio::test(start_paused = true)]
async fn attested_at_starts_with_nonce_bound_attestation() {
    let (verifier, state) = local_verifier();
    let delay = Duration::from_secs(30);
    *state.attestation_delay.lock().unwrap() = delay;
    complete_inference(&verifier, CHAT).await;
    let interval = Duration::from_secs(60);
    for _ in 1..MAX_AGE.as_secs() / interval.as_secs() {
        tokio::time::advance(interval).await;
        complete_inference(&verifier, CHAT).await;
        assert_eq!(LocalServerState::count(&state.attestations), 1);
    }
    assert_eq!(state.drivers.lock().unwrap().len(), 1);
    tokio::time::advance(interval.checked_sub(delay).unwrap()).await;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(state.drivers.lock().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn an_idle_connection_past_the_limit_is_reattested() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    tokio::time::advance(MAX_IDLE_AGE + Duration::from_secs(1)).await;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 2);
}

#[tokio::test]
async fn request_limit_forces_a_new_attestation() {
    let (verifier, state) = local_verifier();
    for _ in 0..crate::attested_pool::MAX_REQUESTS {
        complete_inference(&verifier, CHAT).await;
    }
    assert_eq!(LocalServerState::count(&state.attestations), 1);
    assert_eq!(verifier.idle_connections(CHAT), 0);
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 2);
}

#[tokio::test(start_paused = true)]
async fn an_unsent_inference_is_resealed_once_on_a_fresh_attested_connection() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    *state.closes_before_inference.lock().unwrap() = 1;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 2);
    assert_eq!(LocalServerState::count(&state.gateway_only), 1);
    assert_eq!(LocalServerState::count(&state.inferences), 2);
    assert_eq!(verifier.idle_connections(CHAT), 1);
}

#[tokio::test]
async fn a_second_unsent_failure_is_not_retried_again() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    *state.closes_before_inference.lock().unwrap() = 2;
    let (status, _) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(LocalServerState::count(&state.attestations), 2);
    assert_eq!(LocalServerState::count(&state.inferences), 1);
    assert_eq!(verifier.idle_connections(CHAT), 0);
}

#[tokio::test(start_paused = true)]
async fn an_unsent_retry_requires_successful_fresh_attestation() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    *state.closes_before_inference.lock().unwrap() = 1;
    *state.fault.lock().unwrap() = EvidenceFault::Quote;
    let (status, _) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        LocalServerState::count(&state.attestations),
        1 + upstream_proxy::ATTESTATION_ATTEMPTS
    );
    assert_eq!(LocalServerState::count(&state.inferences), 1);
    assert_eq!(verifier.idle_connections(CHAT), 0);
}

#[tokio::test]
async fn a_consumed_inference_failure_is_not_retried() {
    let (verifier, state) = local_verifier();
    state.reply_next(Reply::Fail);
    let (status, _) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(LocalServerState::count(&state.inferences), 1);
    assert_eq!(verifier.idle_connections(CHAT), 0);
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 2);
}

#[tokio::test(start_paused = true)]
async fn a_timed_out_inference_retires_its_connection_before_reuse() {
    let (verifier, state) = local_verifier();
    state.reply_next(Reply::Stall);
    let started = Instant::now();
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("NEAR inference timed out"), "{body}");
    assert_eq!(started.elapsed(), INFERENCE_TIMEOUT);
    assert_eq!(verifier.idle_connections(CHAT), 0);
    first_driver_stopped(&state).await;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 2);
}

#[tokio::test]
async fn cancelling_an_inference_retires_its_connection() {
    let (verifier, state) = local_verifier();
    state.reply_next(Reply::Stall);
    let worker = verifier.clone();
    let request = tokio::spawn(async move { worker.forward(inference_request(CHAT)).await });
    timeout(Duration::from_secs(1), async {
        while LocalServerState::count(&state.inferences) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert_eq!(verifier.idle_connections(CHAT), 0);
    first_driver_stopped(&state).await;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 2);
}

#[tokio::test]
async fn cancelling_attestation_closes_the_pending_connection() {
    let (verifier, state) = local_verifier();
    *state.attestation_delay.lock().unwrap() = ATTESTATION_TIMEOUT;
    let worker = verifier.clone();
    let request = tokio::spawn(async move { worker.forward(inference_request(CHAT)).await });
    timeout(Duration::from_secs(1), async {
        while LocalServerState::count(&state.attestations) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert_eq!(LocalServerState::count(&state.inferences), 0);
    first_driver_stopped(&state).await;
    *state.attestation_delay.lock().unwrap() = Duration::ZERO;
    complete_inference(&verifier, CHAT).await;
}

#[tokio::test(start_paused = true)]
async fn failed_attestation_never_sends_inference_or_enters_the_pool() {
    let (verifier, state) = local_verifier();
    state.fail_attestation.store(true, Ordering::SeqCst);
    let (status, _) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(LocalServerState::count(&state.inferences), 0);
    assert_eq!(verifier.idle_connections(CHAT), 0);
    state.fail_attestation.store(false, Ordering::SeqCst);
    complete_inference(&verifier, CHAT).await;
}

#[tokio::test]
async fn an_incomplete_stream_discards_its_connection() {
    let (verifier, state) = local_verifier();
    state.reply_next(Reply::Incomplete);
    let response = verifier
        .forward(request_with(CHAT, &buyer_body(CHAT, true)))
        .await;
    let mut body = response.into_body();
    assert!(body.frame().await.unwrap().unwrap().is_data());
    drop(body);
    assert_eq!(verifier.idle_connections(CHAT), 0);
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 2);
}

#[tokio::test(start_paused = true)]
async fn a_response_body_error_discards_its_connection() {
    for stream in [false, true] {
        let (verifier, state) = local_verifier();
        state.reply_next(Reply::BodyError);
        let response = verifier
            .forward(request_with(CHAT, &buyer_body(CHAT, stream)))
            .await;
        let failed = response.status() == StatusCode::BAD_GATEWAY
            || response.into_body().collect().await.is_err();
        assert!(failed, "stream {stream}");
        assert_eq!(verifier.idle_connections(CHAT), 0);
        complete_inference(&verifier, CHAT).await;
        assert_eq!(LocalServerState::count(&state.attestations), 2);
    }
}

#[tokio::test]
async fn a_peer_closed_while_idle_is_reattested_on_checkout() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    state.close_latest_peer().await;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 2);
}

#[tokio::test]
async fn a_fresh_connection_must_be_ready_before_inference() {
    let (verifier, state) = local_verifier();
    state.closes_after_attestation.store(true, Ordering::SeqCst);
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(
        body.contains("fresh NEAR connection is not ready"),
        "{body}"
    );
    assert_eq!(LocalServerState::count(&state.inferences), 0);
    first_driver_stopped(&state).await;
}

#[tokio::test]
async fn an_unsent_retry_must_be_ready_before_inference() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    *state.closes_before_inference.lock().unwrap() = 1;
    state.closes_after_attestation.store(true, Ordering::SeqCst);
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(
        body.contains("fresh NEAR retry connection is not ready"),
        "{body}"
    );
    assert_eq!(LocalServerState::count(&state.inferences), 1);
}

async fn audits_settled(verifier: &NearVerifier, state: &LocalServerState) {
    timeout(Duration::from_secs(5), async {
        while LocalServerState::count(&state.receipts) == 0
            || verifier.audits.available_permits() < MAX_RECEIPT_AUDITS
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_matching_receipt_keeps_the_key() {
    let (mut verifier, state) = local_verifier();
    verifier.receipt_delays = &[Duration::ZERO];
    complete_inference(&verifier, CHAT).await;
    audits_settled(&verifier, &state).await;
    assert!(verifier.revoked.lock().unwrap().is_empty());
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 1);
}

#[tokio::test]
async fn a_streamed_chat_is_audited_by_its_decrypted_id() {
    let (mut verifier, state) = local_verifier();
    verifier.receipt_delays = &[Duration::ZERO];
    let response = verifier
        .forward(request_with(CHAT, &buyer_body(CHAT, true)))
        .await;
    response.into_body().collect().await.unwrap();
    audits_settled(&verifier, &state).await;
    assert!(verifier.revoked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_stream_dropped_at_done_before_upstream_eof_is_still_audited() {
    let (mut verifier, state) = local_verifier();
    verifier.receipt_delays = &[Duration::ZERO];
    state.reply_next(Reply::HeldOpen);
    let response = verifier
        .forward(request_with(CHAT, &buyer_body(CHAT, true)))
        .await;
    let mut body = response.into_body().into_data_stream();
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains("data: [DONE]") {
        seen.extend_from_slice(&body.next().await.unwrap().unwrap());
    }
    drop(body);
    audits_settled(&verifier, &state).await;
    assert_eq!(LocalServerState::count(&state.receipts), 1);
}

#[tokio::test]
async fn a_receipt_for_other_request_bytes_revokes_the_key() {
    let (mut verifier, state) = local_verifier();
    verifier.receipt_delays = &[Duration::ZERO];
    *state.receipt_reply.lock().unwrap() = ReceiptReply::OtherRequest;
    complete_inference(&verifier, CHAT).await;
    audits_settled(&verifier, &state).await;
    assert!(verifier
        .revoked
        .lock()
        .unwrap()
        .contains(&state.model.key().ed25519()));
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("revoked"), "{body}");
    assert_eq!(LocalServerState::count(&state.inferences), 1);
}

#[tokio::test]
async fn an_unverified_receipt_keeps_the_key() {
    for reply in [
        ReceiptReply::Disconnected,
        ReceiptReply::OtherSigner,
        ReceiptReply::OtherCompletion,
    ] {
        let (mut verifier, state) = local_verifier();
        verifier.receipt_delays = &[Duration::ZERO];
        *state.receipt_reply.lock().unwrap() = reply;
        complete_inference(&verifier, CHAT).await;
        audits_settled(&verifier, &state).await;
        assert_eq!(LocalServerState::count(&state.receipts), 1);
        assert!(verifier.revoked.lock().unwrap().is_empty());
        complete_inference(&verifier, CHAT).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_key_is_reverified_when_its_gpu_verdict_expires() {
    let (verifier, state) = local_verifier();
    *state.gpu_verdict_lifetime.lock().unwrap() = Duration::from_secs(60);
    complete_inference(&verifier, CHAT).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.attestations), 2);
    assert_eq!(LocalServerState::count(&state.gpu_checks), 2 * REPLICAS);
}

#[tokio::test(start_paused = true)]
async fn replica_refresh_uses_a_connection_checked_out_within_its_idle_limit() {
    let (verifier, state) = local_verifier();
    *state.gpu_verdict_lifetime.lock().unwrap() = Duration::from_secs(60);
    complete_inference(&verifier, CHAT).await;
    tokio::time::advance(MAX_IDLE_AGE.checked_sub(Duration::from_secs(5)).unwrap()).await;
    *state.attestation_delay.lock().unwrap() = Duration::from_secs(10);
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.gpu_checks), 2 * REPLICAS);
    assert_eq!(LocalServerState::count(&state.gateway_only), 0);
    assert_eq!(state.drivers.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_expires_while_sealing_never_carries_the_request() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    *state.advance_before_inference.lock().unwrap() = MAX_AGE;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(
        state.drivers.lock().unwrap().len(),
        2,
        "sent on a fresh connection"
    );
    assert_eq!(LocalServerState::count(&state.inferences), 2);
}

#[tokio::test]
async fn a_key_revoked_while_sealing_is_not_used() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    *state.revoke_before_inference.lock().unwrap() = Some(Arc::clone(&verifier.revoked));
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("revoked"), "{body}");
    assert_eq!(LocalServerState::count(&state.inferences), 1);
}

#[tokio::test(start_paused = true)]
async fn connections_that_need_no_replica_evidence_ask_only_for_the_gateway() {
    let (mut verifier, state) = local_verifier();
    // The explicit receipt lookup owns the only audit in this test.
    verifier.audits.close();
    // Each exchange needs a fresh connection while the same model key stays current.
    Arc::get_mut(&mut verifier.targets).unwrap()[CHAT.slot].pool =
        Arc::new(Pool::new(crate::attested_pool::PoolLimits {
            idle: 0,
            ..Default::default()
        }));
    complete_inference(&verifier, CHAT).await;
    let generation = verifier.current_key(CHAT).await.unwrap().generation;
    assert_eq!(LocalServerState::count(&state.gateway_only), 0);
    let authorization = HeaderValue::from_static(BEARER);
    let receipt = verifier
        .fetch_receipt(CHAT, "chatcmpl-2", &authorization)
        .await
        .unwrap();
    assert!(receipt.is_some());
    assert_eq!(LocalServerState::count(&state.gateway_only), 1);
    complete_inference(&verifier, CHAT).await;
    assert_eq!(
        verifier.current_key(CHAT).await.unwrap().generation,
        generation
    );
    assert_eq!(LocalServerState::count(&state.receipts), 1);
    assert_eq!(LocalServerState::count(&state.attestations), 3);
    assert_eq!(LocalServerState::count(&state.gpu_checks), REPLICAS);
    assert_eq!(LocalServerState::count(&state.gateway_only), 2);
}

#[tokio::test]
async fn a_gateway_certificate_outside_webpki_fails_before_any_request() {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let (verifier, state) = verifier_trusting(roots);
    let error = verifier.preflight(TARGETS[0], None).await.unwrap_err();
    assert!(format!("{error:#}").contains("UnknownIssuer"), "{error:#}");
    assert_eq!(state.attestations.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_gateway_certificate_for_another_host_fails_before_any_request() {
    const OTHER_ROOT: &[u8] = include_bytes!("../../tests/fixtures/kubetee/test_ca.der");
    const OTHER_LEAF: &[u8] = include_bytes!("../../tests/fixtures/kubetee/test_leaf.der");
    const OTHER_KEY: &[u8] = include_bytes!("../../tests/fixtures/kubetee/test_leaf_key.pk8");
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(OTHER_ROOT)).unwrap();
    let (verifier, state) = verifier_trusting(roots);
    *state.served_certificate.lock().unwrap() = (OTHER_LEAF, OTHER_KEY);
    let error = verifier.preflight(TARGETS[0], None).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("not valid for name"),
        "{error:#}"
    );
    assert_eq!(state.attestations.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn preflight_verifies_every_replica_without_pooling() {
    let (verifier, state) = local_verifier();
    let tally = verifier.preflight(CHAT, None).await.unwrap();
    assert_eq!(
        tally,
        ReplicaTally {
            listed: REPLICAS,
            verified: REPLICAS
        }
    );
    assert_eq!(verifier.idle_connections(CHAT), 0);
    assert_eq!(LocalServerState::count(&state.completed_drivers), 1);
    assert_eq!(LocalServerState::count(&state.gpu_checks), REPLICAS);
    first_driver_stopped(&state).await;
    verifier
        .preflight(CHAT, Some("127.0.0.1".parse().unwrap()))
        .await
        .unwrap();
    assert_eq!(LocalServerState::count(&state.completed_drivers), 2);
    assert_eq!(LocalServerState::count(&state.gpu_checks), 2 * REPLICAS);
    assert_eq!(
        *state.peers.lock().unwrap(),
        [None, Some("127.0.0.1".parse().unwrap())]
    );
    *state.fault.lock().unwrap() = EvidenceFault::ModelName;
    assert!(verifier.preflight(CHAT, None).await.is_err());
}

struct StalledShutdown {
    io: tokio::io::DuplexStream,
    started: Arc<tokio::sync::Notify>,
}

impl tokio::io::AsyncRead for StalledShutdown {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for StalledShutdown {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.started.notify_one();
        std::task::Poll::Pending
    }
}

async fn connection_with_stalled_shutdown(
) -> (Attested, tokio::io::DuplexStream, Arc<tokio::sync::Notify>) {
    let (io, peer) = tokio::io::duplex(4096);
    let started = Arc::new(tokio::sync::Notify::new());
    let (sender, driver) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(StalledShutdown {
            io,
            started: Arc::clone(&started),
        }))
        .await
        .unwrap();
    let connection = Attested {
        sender,
        driver: tokio::spawn(driver),
        attested_at: Instant::now(),
        idle_since: None,
        expires_at: None,
        requests: 0,
        approval: None,
    };
    (connection, peer, started)
}

#[tokio::test(start_paused = true)]
async fn preflight_shutdown_timeout_closes_the_transport() {
    use tokio::io::AsyncReadExt as _;

    let (connection, mut peer, shutdown_started) = connection_with_stalled_shutdown().await;
    let started = Instant::now();
    connection.close(PROVIDER).await.unwrap();
    assert_eq!(started.elapsed(), Duration::from_secs(2));
    timeout(Duration::from_secs(1), shutdown_started.notified())
        .await
        .unwrap();
    let read = timeout(Duration::from_secs(1), peer.read(&mut [0])).await;
    assert_eq!(read.unwrap().unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn cancelling_preflight_shutdown_closes_the_transport() {
    use tokio::io::AsyncReadExt as _;

    let (connection, mut peer, shutdown_started) = connection_with_stalled_shutdown().await;
    let preflight = tokio::spawn(async move { connection.close(PROVIDER).await });
    timeout(Duration::from_secs(1), shutdown_started.notified())
        .await
        .unwrap();
    preflight.abort();
    assert!(preflight.await.unwrap_err().is_cancelled());
    let read = timeout(Duration::from_secs(1), peer.read(&mut [0])).await;
    assert_eq!(read.unwrap().unwrap(), 0);
}

// Real HTTP over an in-memory connection lets Tokio advance simulated time
// without live TLS/attestation services or wall-clock sleeps.
async fn delayed_inference(delay: Duration) -> Result<Response<hyper::body::Incoming>> {
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    let (client, server) = tokio::io::duplex(4096);
    let service = service_fn(move |_request: Request<hyper::body::Incoming>| async move {
        tokio::time::sleep(delay).await;
        Ok::<_, std::convert::Infallible>(Response::new(Body::from("sealed")))
    });
    let server = tokio::spawn(async move {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), service)
            .await
    });
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    let request = Request::builder()
        .method(Method::POST)
        .uri(CHAT_COMPLETIONS)
        .body(Body::from("sealed request"))
        .unwrap();
    let result = send_inference(&mut sender, request)
        .await
        .map_err(|error| match error {
            InferenceSendError::Unsent(error) | InferenceSendError::Failed(error) => error,
        });
    if result.is_err() {
        connection.abort();
        server.abort();
    }
    result
}

#[tokio::test(start_paused = true)]
async fn inference_can_wait_longer_than_the_attestation_deadline() {
    let started = Instant::now();
    let response = delayed_inference(Duration::from_secs(121)).await.unwrap();
    assert!(started.elapsed() >= Duration::from_secs(121));
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn inference_still_times_out_at_the_route_deadline() {
    let started = Instant::now();
    let error = delayed_inference(Duration::from_secs(1801))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "NEAR inference timed out");
    assert_eq!(started.elapsed(), Duration::from_secs(1800));
}

#[tokio::test]
async fn transient_attestation_failure_is_retried_before_inference() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&attempts);
    retry_attestation(PROVIDER, || {
        let attempt = observed.fetch_add(1, Ordering::SeqCst);
        async move {
            if attempt < 2 {
                bail!("transient verifier failure")
            }
            Ok(())
        }
    })
    .await
    .unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
}

// Exercise real HTTP headers and a split body while Tokio advances time.
async fn attestation_response(
    header_delay: Duration,
    body_delay: Duration,
    status: StatusCode,
    tail: Bytes,
) -> Result<Bytes> {
    use futures_util::stream;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;

    let (client, server) = tokio::io::duplex(4096);
    let service = service_fn(move |_request: Request<hyper::body::Incoming>| {
        let tail = tail.clone();
        async move {
            tokio::time::sleep(header_delay).await;
            let chunks = stream::once(async { Ok::<_, Infallible>(Bytes::from_static(b"{")) })
                .chain(stream::once(async move {
                    tokio::time::sleep(body_delay).await;
                    Ok::<_, Infallible>(tail)
                }));
            let mut response = Response::new(Body::from_stream(chunks));
            *response.status_mut() = status;
            Ok::<_, Infallible>(response)
        }
    });
    let server = tokio::spawn(async move {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), service)
            .await
    });
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    let request = report_request(Some(CHAT), &[1; 32])?;
    let result = timeout(
        Duration::from_secs(121),
        fetch_attestation(&mut sender, request),
    )
    .await;
    connection.abort();
    server.abort();
    result.context("test watchdog expired before attestation deadline")?
}

#[tokio::test(start_paused = true)]
async fn attestation_deadline_covers_headers_and_partial_body_together() {
    for (header_secs, body_secs) in [(121, 0), (0, 121), (90, 31)] {
        let started = Instant::now();
        let error = attestation_response(
            Duration::from_secs(header_secs),
            Duration::from_secs(body_secs),
            StatusCode::OK,
            Bytes::from_static(b"}"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "NEAR attestation request timed out");
        assert_eq!(started.elapsed(), Duration::from_secs(120));
    }
}

#[tokio::test(start_paused = true)]
async fn attestation_rejects_error_status_and_oversized_bodies() {
    let error = attestation_response(
        Duration::ZERO,
        Duration::from_secs(121),
        StatusCode::SERVICE_UNAVAILABLE,
        Bytes::new(),
    )
    .await
    .unwrap_err();
    assert!(error
        .to_string()
        .contains("attestation endpoint returned 503"));
    let error = attestation_response(
        Duration::ZERO,
        Duration::ZERO,
        StatusCode::OK,
        Bytes::from(vec![b' '; ATTESTATION_LIMIT]),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("read NEAR attestation response"));
}

#[tokio::test(start_paused = true)]
async fn a_key_that_expires_while_sealing_is_reverified_before_dispatch() {
    let (verifier, state) = local_verifier();
    *state.gpu_verdict_lifetime.lock().unwrap() = Duration::from_secs(60);
    complete_inference(&verifier, CHAT).await;
    *state.advance_before_inference.lock().unwrap() = Duration::from_secs(61);
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.gpu_checks), 2 * REPLICAS);
    assert_eq!(LocalServerState::count(&state.inferences), 2);
}

#[tokio::test]
async fn concurrent_cold_connections_fetch_replica_evidence_once() {
    let (verifier, state) = local_verifier();
    *state.attestation_delay.lock().unwrap() = Duration::from_millis(50);
    tokio::join!(
        complete_inference(&verifier, CHAT),
        complete_inference(&verifier, CHAT),
        complete_inference(&verifier, CHAT),
    );
    let full =
        LocalServerState::count(&state.attestations) - LocalServerState::count(&state.gateway_only);
    assert_eq!(full, 1, "one replica report for the burst");
    assert_eq!(LocalServerState::count(&state.gpu_checks), REPLICAS);
    assert_eq!(LocalServerState::count(&state.inferences), 3);
}

#[tokio::test]
async fn a_gateway_connection_expires_with_its_quote_collateral() {
    let (verifier, state) = local_verifier();
    *state.quote_lifetime.lock().unwrap() = Duration::from_secs(100);
    let (connection, _) = verifier
        .connect_and_attest(TARGETS[0], None, false)
        .await
        .unwrap();
    let left = connection.expires_at.unwrap() - chrono::Utc::now();
    assert!((98..=100).contains(&left.num_seconds()), "{left}");
}

#[tokio::test]
async fn a_streamed_receipt_for_other_request_bytes_revokes_the_key() {
    let (mut verifier, state) = local_verifier();
    verifier.receipt_delays = &[Duration::ZERO];
    *state.receipt_reply.lock().unwrap() = ReceiptReply::OtherRequest;
    let response = verifier
        .forward(request_with(CHAT, &buyer_body(CHAT, true)))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap();
    audits_settled(&verifier, &state).await;
    assert!(verifier
        .revoked
        .lock()
        .unwrap()
        .contains(&state.model.key().ed25519()));
}

#[tokio::test]
async fn a_rate_limit_passes_a_bounded_retry_hint_and_no_near_body() {
    for (sent, passed) in [("7", "7"), ("86400", "300")] {
        let (verifier, state) = local_verifier();
        state.reply_next(Reply::RateLimited(sent));
        let response = verifier.forward(inference_request(CHAT)).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[RETRY_AFTER], passed);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(!String::from_utf8_lossy(&body).contains("near says"));
    }
}

#[tokio::test]
async fn only_an_exhausted_near_account_reads_as_a_drain() {
    use crate::gateway_contract::gateway_reads_drain;
    let exhausted = r#"{"error":{"message":"No credits available.","type":"no_credits","param":null,"code":null}}"#;
    let over = r#"{"error":{"message":"Credit limit exceeded.","type":"insufficient_credits","param":null,"code":null}}"#;
    for (body, status, drains) in [
        (exhausted, StatusCode::PAYMENT_REQUIRED, true),
        (over, StatusCode::SERVICE_UNAVAILABLE, false),
    ] {
        let (verifier, state) = local_verifier();
        state.reply_next(Reply::Status(StatusCode::PAYMENT_REQUIRED, body));
        let (answered, text) = failure(&verifier, inference_request(CHAT)).await;
        assert_eq!(answered, status, "{text}");
        assert_eq!(gateway_reads_drain(answered, &text), drains, "{text}");
    }
}

#[tokio::test]
async fn a_model_the_near_account_may_not_use_is_rerouted() {
    use crate::gateway_contract::{gateway_status_verdict, GatewayStatusVerdict};
    let refused = r#"{"error":{"message":"Model 'z-ai/glm-5.3-flash' not found. It's not a valid model name or alias.","type":"invalid_request_error","param":"model","code":null}}"#;
    let (verifier, state) = local_verifier();
    state.reply_next(Reply::Status(StatusCode::BAD_REQUEST, refused));
    let (status, text) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(
        gateway_status_verdict(status),
        GatewayStatusVerdict::RerouteModel,
        "{text}"
    );
    assert!(text.contains("gm_near_model_not_permitted"), "{text}");
}

#[tokio::test]
async fn a_key_not_pinned_to_the_model_fails_closed_before_sealing() {
    static ANOTHER_KEY: LazyLock<Vec<(&'static str, &'static str)>> = LazyLock::new(|| {
        let hex: &'static str = ModelSide::new(8).key().hex().leak();
        vec![(CHAT.model, hex)]
    });
    let (mut verifier, state) = local_verifier();
    verifier.model_keys = &ANOTHER_KEY;
    let (status, text) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{text}");
    assert!(text.contains("is not NEAR's key for"), "{text}");
    assert_eq!(LocalServerState::count(&state.inferences), 0);
}

// NEAR's own limit (cloud-api conversions.rs) and an engine's, which NEAR
// passes on as a provider_error message.
const NEAR_CONTEXT_LIMIT: &str = r#"{"error":{"message":"This request needs more context than this model allows for your organization (limit: 100000 tokens).","type":"invalid_request_error","param":null,"code":"context_length_exceeded"}}"#;
const ENGINE_CONTEXT_LIMIT: &str = r#"{"error":{"message":"This model's maximum context length is 262144 tokens.","type":"provider_error","param":null,"code":null}}"#;

#[tokio::test]
async fn a_context_window_refusal_keeps_its_code_and_no_near_text() {
    for body in [NEAR_CONTEXT_LIMIT, ENGINE_CONTEXT_LIMIT] {
        let (verifier, state) = local_verifier();
        state.reply_next(Reply::Status(StatusCode::BAD_REQUEST, body));
        let (status, text) = failure(&verifier, inference_request(CHAT)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(error["error"]["code"], "context_length_exceeded", "{text}");
        assert!(
            !text.contains("organization") && !text.contains("262144"),
            "{text}"
        );
    }
    let (verifier, state) = local_verifier();
    let other = r#"{"error":{"message":"temperature must be at most 2","code":"invalid_value"}}"#;
    state.reply_next(Reply::Status(StatusCode::BAD_REQUEST, other));
    let (status, text) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        !crate::gateway_contract::signals_context_window(&text),
        "{text}"
    );
}

#[tokio::test]
async fn a_request_too_large_to_seal_under_the_gateway_limit_is_refused_locally() {
    for content_len in [13 * 1024 * 1024, 26 * 1024 * 1024] {
        let (verifier, state) = local_verifier();
        let mut body = buyer_body(CHAT, false);
        body["messages"][1]["content"] = Value::from("x".repeat(content_len));
        let (status, text) = failure(&verifier, request_with(CHAT, &body)).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
        assert_eq!(LocalServerState::count(&state.attestations), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_key_is_reverified_once_its_evidence_expires_by_the_wall_clock() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    {
        let mut slot = verifier.state(CHAT).key.lock().await;
        let key = slot.as_mut().unwrap();
        key.evidence_expires_at = tee_evidence::unix_now().unwrap();
        assert!(Instant::now() < key.usable_until);
    }
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.gpu_checks), 2 * REPLICAS);
}

#[tokio::test]
async fn dispatch_requires_the_checkpoint_interval_even_after_a_clock_step() {
    let (verifier, state) = local_verifier();
    let prepared = request::prepare(inference_request(CHAT), &verifier.budget)
        .await
        .unwrap();
    let (connection, mut key) = verifier.checkout(CHAT, "first connection").await.unwrap();
    assert!(verifier.usable_key(CHAT, &key));
    key.checkpoint_issued_at = tee_evidence::unix_now().unwrap() + 60;
    let sent = verifier.attempt(&prepared, connection, key).await.unwrap();
    assert!(matches!(sent, Err(InferenceSendError::Unsent(_))));
    assert_eq!(LocalServerState::count(&state.inferences), 0);
}

#[tokio::test]
async fn a_key_forgotten_while_sealing_is_resealed_before_dispatch() {
    let (verifier, state) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    *state.forget_before_inference.lock().unwrap() = Some(verifier.clone());
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.gpu_checks), 2 * REPLICAS);
    assert_eq!(LocalServerState::count(&state.inferences), 2);
}

#[tokio::test]
async fn a_buffered_response_holds_its_budget_and_refused_work_never_reaches_near() {
    let (mut verifier, state) = local_verifier();
    // One MiB for the request while it is sealed, one for the response.
    verifier.budget = Arc::new(Semaphore::new(2));
    let response = verifier.forward(inference_request(CHAT)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        verifier.budget.available_permits(),
        1,
        "the response is held until delivered; the request part is released"
    );
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("gm_near_busy"), "{body}");
    assert_eq!(
        LocalServerState::count(&state.inferences),
        1,
        "refused before NEAR"
    );
    response.into_body().collect().await.unwrap();
    assert_eq!(verifier.budget.available_permits(), 2);
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&state.inferences), 2);
}

#[tokio::test]
async fn a_request_larger_than_the_budget_is_refused_before_any_connection() {
    let (mut verifier, state) = local_verifier();
    verifier.budget = Arc::new(Semaphore::new(4));
    let mut body = buyer_body(CHAT, true);
    body["messages"][1]["content"] = Value::from("x".repeat(2 * 1024 * 1024));
    let (status, text) = failure(&verifier, request_with(CHAT, &body)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    assert_eq!(LocalServerState::count(&state.attestations), 0);
    assert_eq!(verifier.budget.available_permits(), 4);
}

#[tokio::test]
async fn concurrent_requests_share_a_failed_key_verification() {
    let (verifier, state) = local_verifier();
    *state.fault.lock().unwrap() = EvidenceFault::GpuVerdict;
    *state.attestation_delay.lock().unwrap() = Duration::from_millis(50);
    let (first, second, third) = tokio::join!(
        failure(&verifier, inference_request(CHAT)),
        failure(&verifier, inference_request(CHAT)),
        failure(&verifier, inference_request(CHAT)),
    );
    for (status, body) in [first, second, third] {
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    }
    let full =
        LocalServerState::count(&state.attestations) - LocalServerState::count(&state.gateway_only);
    assert_eq!(full, 1, "one replica verification for every waiter");
}

#[tokio::test]
async fn a_replica_presenting_another_key_fails_only_itself() {
    let (verifier, state) = local_verifier();
    *state.fault.lock().unwrap() = EvidenceFault::SecondReplicaOwnKey;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(*state.sent_keys.lock().unwrap(), [state.model.key().hex()]);
    assert_eq!(
        *verifier.state(CHAT).tally.lock().unwrap(),
        ReplicaTally {
            listed: REPLICAS,
            verified: REPLICAS - 1
        }
    );
}

#[tokio::test]
async fn a_fresh_receipt_connection_past_its_collateral_never_carries_the_credential() {
    let (verifier, state) = local_verifier();
    *state.quote_lifetime.lock().unwrap() = Duration::ZERO;
    let authorization = HeaderValue::from_static(BEARER);
    let error = verifier
        .fetch_receipt(CHAT, "chatcmpl-1", &authorization)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("expired"), "{error:#}");
    assert_eq!(LocalServerState::count(&state.receipts), 0);
}

#[tokio::test(start_paused = true)]
async fn a_known_verification_failure_fails_without_connecting_until_the_backoff_passes() {
    let (verifier, state) = local_verifier();
    *state.fault.lock().unwrap() = EvidenceFault::GpuVerdict;
    let (status, _) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let connections = state.drivers.lock().unwrap().len();
    assert_eq!(connections, 1, "retries reuse the known failure");
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("within the last"), "{body}");
    assert_eq!(state.drivers.lock().unwrap().len(), connections);
    *state.fault.lock().unwrap() = EvidenceFault::None;
    tokio::time::advance(REFRESH_BACKOFF).await;
    complete_inference(&verifier, CHAT).await;
}

#[tokio::test]
async fn preflight_reports_partial_approval() {
    let (verifier, state) = local_verifier();
    *state.fault.lock().unwrap() = EvidenceFault::SecondReplicaKeyUnbound;
    let tally = verifier.preflight(CHAT, None).await.unwrap();
    assert_eq!(
        tally,
        ReplicaTally {
            listed: REPLICAS,
            verified: REPLICAS - 1
        }
    );
}

#[tokio::test(start_paused = true)]
async fn a_model_can_recover_on_another_gateway_after_backoff() {
    let (mut verifier, first) = local_verifier();
    *first.fault.lock().unwrap() = EvidenceFault::NoReplicas;
    let second = Arc::new(LocalServerState::default());
    verifier.test_factory = Some(Arc::new(LocalConnectionFactory {
        state: first.clone(),
        alternate: Some(second.clone()),
    }));
    for _ in 0..2 {
        let (status, _) = failure(&verifier, inference_request(CHAT)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
    }
    assert_eq!(LocalServerState::count(&first.attestations), 1);
    assert_eq!(LocalServerState::count(&second.attestations), 0);
    tokio::time::advance(REFRESH_BACKOFF).await;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(LocalServerState::count(&first.inferences), 0);
    assert_eq!(LocalServerState::count(&second.inferences), 1);
}

#[tokio::test(start_paused = true)]
async fn stalled_response_bodies_share_the_inference_deadline() {
    for stream in [false, true] {
        let (verifier, state) = local_verifier();
        state.reply_next(Reply::Incomplete);
        let started = Instant::now();
        let failed = timeout(INFERENCE_TIMEOUT + Duration::from_secs(1), async {
            let response = verifier
                .forward(request_with(CHAT, &buyer_body(CHAT, stream)))
                .await;
            if stream {
                let mut body = response.into_body().into_data_stream();
                let first = body.next().await.unwrap().unwrap();
                assert!(!String::from_utf8_lossy(&first).contains("usage"));
                body.next().await.unwrap().is_err()
            } else {
                response.status() == StatusCode::BAD_GATEWAY
            }
        })
        .await;
        assert!(matches!(failed, Ok(true)));
        assert_eq!(started.elapsed(), INFERENCE_TIMEOUT);
        assert_eq!(verifier.idle_connections(CHAT), 0);
        assert_eq!(verifier.budget.available_permits(), BUDGET_MIB);
        first_driver_stopped(&state).await;
    }
}

#[tokio::test]
async fn preflight_is_independent_of_serving_state() {
    let (verifier, _) = local_verifier();
    verifier.preflight(CHAT, None).await.unwrap();
    assert!(verifier.current_key(CHAT).await.is_none());
    complete_inference(&verifier, CHAT).await;
    let key = verifier.current_key(CHAT).await.unwrap();
    verifier.preflight(CHAT, None).await.unwrap();
    assert!(verifier.usable_key(CHAT, &key));
}

#[tokio::test(start_paused = true)]
async fn a_late_421_does_not_discard_a_newer_verification() {
    let (verifier, _) = local_verifier();
    complete_inference(&verifier, CHAT).await;
    let first = verifier.current_key(CHAT).await.unwrap();
    tokio::time::advance(MAX_AGE).await;
    complete_inference(&verifier, CHAT).await;
    verifier.forget_key(CHAT, first.generation);
    assert!(verifier.current_key(CHAT).await.is_some());
}

#[tokio::test]
async fn a_missing_checkpoint_pauses_inference_before_connecting() {
    let (mut verifier, state) = local_verifier();
    let missing = std::env::temp_dir().join(format!(
        "absent-{}",
        hex::encode(tee_evidence::random_bytes::<16>())
    ));
    verifier.checkpoints = Arc::new(checkpoint::Reader::new(Some(missing)).unwrap());
    let (status, _) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(state.drivers.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_early_stream_abort_preserves_the_supplier_id() {
    let (verifier, state) = local_verifier();
    state.reply_next(Reply::AbortFirst(Some(503)));
    let response = verifier
        .forward(request_with(CHAT, &buyer_body(CHAT, true)))
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers().get("request-id").unwrap(), BILLING_ID);
}

#[tokio::test(start_paused = true)]
async fn authenticated_stream_end_completes_even_when_the_gateway_holds_the_socket() {
    let (verifier, state) = local_verifier();
    state.reply_next(Reply::HeldOpen);
    let response = verifier
        .forward(request_with(CHAT, &buyer_body(CHAT, true)))
        .await;
    let bytes = timeout(READY_TIMEOUT * 2, response.into_body().collect())
        .await
        .unwrap()
        .unwrap()
        .to_bytes();
    assert!(bytes.ends_with(b"data: [DONE]\n\n"));
    assert_eq!(verifier.idle_connections(CHAT), 0);
}

#[tokio::test]
async fn a_disconnect_after_authenticated_completion_preserves_the_stream() {
    let (verifier, state) = local_verifier();
    state.reply_next(Reply::HeldOpen);
    let response = verifier
        .forward(request_with(CHAT, &buyer_body(CHAT, true)))
        .await;
    let mut body = response.into_body().into_data_stream();
    let mut seen = Vec::new();
    while !seen.ends_with(b"data: [DONE]\n\n") {
        seen.extend_from_slice(&body.next().await.unwrap().unwrap());
    }
    state.servers.lock().unwrap().last().unwrap().abort();
    let tail = body.next().await;
    assert!(tail.is_none(), "{tail:?}");
    assert_eq!(verifier.idle_connections(CHAT), 0);
    assert_eq!(
        String::from_utf8(seen)
            .unwrap()
            .matches("\"usage\"")
            .count(),
        1
    );
}

#[tokio::test]
async fn the_response_budget_follows_bytes_queued_for_delivery() {
    let (verifier, _) = local_verifier();
    let response = verifier.forward(inference_request(IMAGES)).await;
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(verifier.budget.available_permits(), BUDGET_MIB - 1);
    drop(bytes);
    assert_eq!(verifier.budget.available_permits(), BUDGET_MIB);
}

#[tokio::test(start_paused = true)]
async fn the_route_deadline_releases_a_stalled_request_reservation() {
    let (verifier, state) = local_verifier();
    let mut request = inference_request(CHAT);
    *request.body_mut() =
        Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
    let response = timeout(
        INFERENCE_TIMEOUT + Duration::from_secs(1),
        verifier.forward(request),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(verifier.budget.available_permits(), BUDGET_MIB);
    assert!(state.drivers.lock().unwrap().is_empty());
}

const LEASE_DURATION: Duration = Duration::from_secs(30);
const UNLISTED_IMAGE: &str = "nearaidev/compose-manager@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// A registry that leases [`UNLISTED_FILE`] while `granted` is set, else answers 404.
async fn lease_registry(granted: Arc<AtomicBool>) -> lease::Client {
    lease::tests::lease_client(move || async move {
        if !granted.load(Ordering::SeqCst) {
            return (StatusCode::NOT_FOUND, String::new());
        }
        let expires_at = tee_evidence::unix_now().unwrap() + LEASE_DURATION.as_secs();
        let value = format!("{}@{}", UNLISTED_FILE.0, UNLISTED_FILE.1);
        let scope = &mut local_policy()["versions"][UNLISTED_FILE.0][UNLISTED_FILE.1];
        // Only the checkpoint supplies manager image pins.
        scope["compose_manager_images"] = serde_json::json!([UNLISTED_IMAGE]);
        let body = lease::tests::lease_answer(&value, scope, expires_at);
        (StatusCode::OK, body.to_string())
    })
    .await
}

/// A local verifier whose signed checkpoint omits [`UNLISTED_FILE`], consulting `leases`.
fn unlisted_verifier(leases: Arc<lease::Client>) -> (NearVerifier, Arc<LocalServerState>) {
    let (mut verifier, state) = local_verifier();
    verifier.checkpoints =
        Arc::new(checkpoint::Reader::with_fixture_policy(&POLICY_WITHOUT_FIXTURE_VERSION).unwrap());
    verifier.leases = leases;
    (verifier, state)
}

#[tokio::test]
async fn a_leased_compose_version_serves_only_while_the_registry_leases_it() {
    let granted = Arc::new(AtomicBool::new(false));
    let (verifier, state) = unlisted_verifier(Arc::new(lease_registry(Arc::clone(&granted)).await));
    state.redeployed.store(true, Ordering::SeqCst);

    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("unreviewed"), "{body}");

    granted.store(true, Ordering::SeqCst);
    tokio::time::pause();
    tokio::time::advance(REFRESH_BACKOFF).await;
    tokio::time::resume();
    complete_inference(&verifier, CHAT).await;
    let key = verifier.current_key(CHAT).await.unwrap();
    assert!(key.usable_until <= Instant::now() + LEASE_DURATION);
    assert!(
        key.evidence_expires_at <= tee_evidence::unix_now().unwrap() + LEASE_DURATION.as_secs()
    );

    granted.store(false, Ordering::SeqCst);
    tokio::time::pause();
    tokio::time::advance(LEASE_DURATION).await;
    tokio::time::resume();
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("unreviewed"), "{body}");
}

#[tokio::test]
async fn a_lease_cannot_supply_the_manager_image_pin_for_its_replica() {
    let leases = lease_registry(Arc::new(AtomicBool::new(true))).await;
    let (verifier, state) = unlisted_verifier(Arc::new(leases));
    state.redeployed.store(true, Ordering::SeqCst);
    *state.fault.lock().unwrap() = EvidenceFault::UnlistedManagerImage;

    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains(UNLISTED_IMAGE), "{body}");
    assert_eq!(LocalServerState::count(&state.inferences), 0);
}

#[tokio::test]
async fn an_old_deployment_is_not_leased() {
    let leases = lease_registry(Arc::new(AtomicBool::new(true))).await;
    let (verifier, _state) = unlisted_verifier(Arc::new(leases));
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("unreviewed"), "{body}");
}

#[tokio::test]
async fn another_key_does_not_prevent_lookup_for_the_pinned_replica() {
    let leases = lease_registry(Arc::new(AtomicBool::new(true))).await;
    let (verifier, state) = unlisted_verifier(Arc::new(leases));
    state.redeployed.store(true, Ordering::SeqCst);
    *state.fault.lock().unwrap() = EvidenceFault::FirstReplicaOwnKey;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(verifier.state(CHAT).tally.lock().unwrap().verified, 1);
}

#[tokio::test]
async fn invalid_manager_logs_do_not_trigger_lookups() {
    let calls = Arc::new(AtomicUsize::new(0));
    let registry = Arc::new(
        lease::tests::lease_client({
            let calls = Arc::clone(&calls);
            move || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                StatusCode::NOT_FOUND
            }
        })
        .await,
    );
    for (fault, reason) in [
        (EvidenceFault::ComposeManager, "actions_hash"),
        (
            EvidenceFault::MissingManagerStart,
            "no deployment manager start",
        ),
    ] {
        let (verifier, state) = unlisted_verifier(Arc::clone(&registry));
        state.redeployed.store(true, Ordering::SeqCst);
        *state.fault.lock().unwrap() = fault;
        let (status, body) = failure(&verifier, inference_request(CHAT)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(body.contains(reason), "{body}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "{fault:?}");
    }
}

#[tokio::test]
async fn an_unlisted_compose_version_with_a_mismatched_lease_is_rejected() {
    let leases = lease::tests::lease_client(|| async {
        let scope = &local_policy()["versions"][UNLISTED_FILE.0][UNLISTED_FILE.1];
        let expires = tee_evidence::unix_now().unwrap() + LEASE_DURATION.as_secs();
        let other = format!("prod/other.yaml@{}", UNLISTED_FILE.1);
        axum::Json(lease::tests::lease_answer(&other, scope, expires))
    })
    .await;
    let (verifier, state) = unlisted_verifier(Arc::new(leases));
    state.redeployed.store(true, Ordering::SeqCst);
    let (status, body) = failure(&verifier, inference_request(CHAT)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("unreviewed"), "{body}");
}

#[tokio::test]
async fn another_key_does_not_prevent_verifying_the_pinned_replica() {
    let (verifier, state) = local_verifier();
    *state.fault.lock().unwrap() = EvidenceFault::FirstReplicaOwnKey;
    complete_inference(&verifier, CHAT).await;
    assert_eq!(verifier.state(CHAT).tally.lock().unwrap().verified, 1);
}
