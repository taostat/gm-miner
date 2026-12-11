//! Attested forwarding of `KubeTEE` chat completions.
//!
//! Each upstream connection to `llm.kubetee.ai` is attested before use and
//! renewed every 10 minutes. On a new TLS 1.3 connection the proxy fetches a
//! quote bound to a fresh nonce and verifies it. AMD SNP evidence must also
//! match an exact measurement/host-data pair in `KubeTEE`'s signed, cached
//! release-measurement document. Every response needs a
//! `kubetee.attestation.v2`
//! quote-bound per-boot key binding (the quote's `report_data` is
//! `SHA-384(tag ‖ framed(pkix) ‖ framed(nonce) ‖ framed(context)) ‖ 16 zero
//! bytes` for the in-guest generated key the response names), a keyset naming
//! this connection's serving key and unexpired, Intel DCAP chain and an
//! `UpToDate` TCB, a TDX report with debug off, the event log replaying to
//! RTMR0-3, and a `key_possession` signature over the quote-bound
//! `report_data` under the very key the quote commits. A response without the
//! v2 binding fails closed. Chat requests are then sent on attested
//! connections only, one at a time per connection, and never after the
//! keyset's deadline. An SNP connection is also used only while the cached
//! release document is fresh and still admits its chip and release; that is
//! re-read from the cache at every checkout, with no network call.

pub mod binding;
pub mod evidence;
pub mod evidence_snp;
pub mod pool;
pub mod reference;
mod snp_collateral;
mod snp_platform;
pub mod snp_receipt;

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::http::header::{AUTHORIZATION, HOST};
use axum::http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use chrono::{DateTime, Utc};
use dcap_qvl::collateral::CollateralClient;
use dcap_qvl::policy::QuoteClaims;
use http_body_util::{BodyExt as _, Limited};
use hyper::body::Incoming;
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use tokio::time::{timeout, Instant};
use tokio_rustls::TlsConnector;

use crate::attested_pool::Approval;
use crate::tee_evidence;
use crate::upstream_proxy::{self, retry_attestation, strip_hop_by_hop, UpstreamConnection};
use evidence::{AttestationPayload, TeeMeasurements};
use pool::{Lease, Limits, Pool};

pub use crate::upstream_proxy::ATTESTATION_ATTEMPTS;

/// The name the proxy's logs and error bodies use.
pub const PROVIDER: &str = "KubeTEE";
/// Where the proxy listens; Envoy's `kubetee_verify_proxy` cluster points here.
pub const BIND_ADDR: &str = "127.0.0.1:8084";
/// The only upstream host.
pub const HOST_NAME: &str = "llm.kubetee.ai";
/// Header carrying the upstream model id Envoy selected for this request.
pub const SELECTOR_HEADER: &str = "x-gm-upstream-model";
const SESSION_ID_HEADER: &str = "x-gm-session-id";
const LITELLM_SESSION_ID_HEADER: &str = "x-litellm-session-id";
pub const CHAT_COMPLETIONS: &str = "/v1/chat/completions";
pub const MODELS: &str = "/v1/models";

/// Every `KubeTEE` chat model gm sources, by the upstream id its route
/// names (`kubetee/<id>` in `docs/sourcing.md`).
/// The id is also the gateway model the request carries; `KubeTEE`'s chat
/// model ids end in `-tee`.
pub const TARGETS: [&str; 1] = ["moonshotai/kimi-k3.1-pro-tee"];

/// Image models the direct `/v1/images/generations` route serves. They are
/// listed in model discovery; chat for them is refused.
pub const IMAGE_MODELS: [&str; 1] = ["minimaxai/minimax-h3-image-tee"];

/// Video models the direct `/v1/videos` job routes serve. They are listed in
/// model discovery; chat for them is refused.
pub const VIDEO_MODELS: [&str; 1] = ["minimaxai/minimax-h3-tee"];

/// Header families the supplier sets that are removed in both directions.
const SUPPLIER_HEADER_PREFIXES: [&str; 2] = ["x-kubetee-", "x-litellm-"];
const BODY_LIMIT: usize = 2 * 1024 * 1024;
/// The largest chat request body the proxy reads.
const REQUEST_LIMIT: usize = 32 * 1024 * 1024;
/// How long a pooled connection may take to accept its next request.
const READY_TIMEOUT: Duration = Duration::from_secs(1);
/// Envoy's route timeout: a non-streaming completion sends its headers
/// only when it is done.
const INFERENCE_TIMEOUT: Duration = Duration::from_secs(1800);

/// Verifies a quote's Intel signature chain.
#[async_trait]
pub trait QuoteChain: Send + Sync {
    /// The claims of `quote`, its signature chain verified against Intel
    /// collateral, and the Unix time it was verified at. That time is read
    /// after the collateral is fetched and also bounds the appraisal.
    ///
    /// # Errors
    ///
    /// Returns an error when collateral cannot be fetched, the clock cannot
    /// be read, or the signature chain does not verify.
    async fn verify(&self, quote: &[u8]) -> Result<(QuoteClaims, u64)>;
}

struct Pccs(CollateralClient);

#[async_trait]
impl QuoteChain for Pccs {
    async fn verify(&self, quote: &[u8]) -> Result<(QuoteClaims, u64)> {
        let collateral = tee_evidence::fetch_collateral(&self.0, quote).await?;
        let now = tee_evidence::unix_now()?;
        Ok((
            tee_evidence::verify_signature_chain(quote, collateral, now)?,
            now,
        ))
    }
}

/// What a successful attestation of one connection found.
#[derive(Clone, Debug)]
pub struct Attestation {
    pub pod: String,
    pub peer: SocketAddr,
    pub measurements: TeeMeasurements,
    /// UTC deadline of the served keyset; the connection is not used after it.
    pub keyset_not_after: DateTime<Utc>,
    /// SNP-only public appraisal inputs. No private signing inputs are stored.
    pub replay: Option<snp_receipt::AppraisalReplay>,
    /// SNP-only: holds while the release document still admits this machine.
    approval: Option<Arc<dyn Approval>>,
}

#[derive(Clone)]
pub struct KubeteeVerifier {
    tls: TlsConnector,
    address: Option<SocketAddr>,
    quote_chain: Arc<dyn QuoteChain>,
    nonce: fn() -> [u8; 32],
    limits: Limits,
    pool: Arc<Pool>,
    references: Option<reference::ReferenceCache>,
    crls: Option<Arc<dyn snp_collateral::IntermediateCrlFetch>>,
    clock: reference::Clock,
    /// Test-only peer certificate for replaying a captured keyset. Local TLS
    /// possession still uses the actual local test connection's leaf.
    #[cfg(test)]
    tls_binding_leaf: Option<Vec<u8>>,
}

impl fmt::Debug for KubeteeVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KubeteeVerifier")
            .finish_non_exhaustive()
    }
}

impl KubeteeVerifier {
    /// Build the verifier: TLS 1.3 only, `WebPKI` roots, HTTP/1.1, and Intel
    /// collateral from Phala's PCCS unless `PCCS_URL` overrides it.
    ///
    /// # Errors
    ///
    /// Returns an error when the collateral client, document client, or TLS
    /// configuration cannot be built.
    pub fn new() -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut verifier = Self::from_parts(
            roots,
            None,
            Arc::new(Pccs(tee_evidence::collateral_client()?)),
            tee_evidence::random_nonce,
            Limits::default(),
        );
        verifier.references = Some(
            reference::ReferenceCache::production()
                .context("configure KubeTEE signed SNP release membership")?,
        );
        verifier.crls = Some(Arc::new(
            snp_collateral::HttpsIntermediateCrlFetch::new()
                .context("configure mandatory AMD intermediate revocation collateral")?,
        ));
        Ok(verifier)
    }

    #[cfg(test)]
    fn with_parts(
        roots: RootCertStore,
        address: Option<SocketAddr>,
        quote_chain: Arc<dyn QuoteChain>,
        nonce: fn() -> [u8; 32],
        limits: Limits,
    ) -> Self {
        Self::from_parts(roots, address, quote_chain, nonce, limits)
    }

    fn from_parts(
        roots: RootCertStore,
        address: Option<SocketAddr>,
        quote_chain: Arc<dyn QuoteChain>,
        nonce: fn() -> [u8; 32],
        limits: Limits,
    ) -> Self {
        let mut config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            tls: TlsConnector::from(Arc::new(config)),
            address,
            quote_chain,
            nonce,
            limits,
            pool: Arc::new(Pool::new(limits.pool_limits())),
            references: None,
            crls: None,
            clock: reference::system_clock(),
            #[cfg(test)]
            tls_binding_leaf: None,
        }
    }

    /// Attest one new connection, sending no inference, and close it.
    ///
    /// # Errors
    ///
    /// Returns an error when every attempt to connect and attest fails.
    pub async fn preflight(&self) -> Result<Attestation> {
        let (connection, attestation, _) = self.connect_and_attest().await?;
        drop(connection.sender);
        upstream_proxy::finish_connection(PROVIDER, connection.driver).await?;
        Ok(attestation)
    }

    /// Send `request` on an attested connection: an idle pooled one, or a
    /// new one once its attestation verifies.
    ///
    /// # Errors
    ///
    /// Returns an error for a request outside the target list, or for any
    /// attestation or upstream failure. A request is never sent on a
    /// connection whose attestation failed, and never sent twice.
    pub async fn forward(&self, request: Request<Body>) -> Result<Response<Body>> {
        let selector = validate_request(&request)?;
        let request = timeout(
            self.limits.request_read_timeout,
            require_body_model(request, selector),
        )
        .await
        .context("reading the KubeTEE chat request timed out")??;
        let upstream = upstream_request(request)?;
        let mut connection = self.checkout().await?;
        connection.requests += 1;
        let response =
            match timeout(INFERENCE_TIMEOUT, connection.sender.send_request(upstream)).await {
                Ok(Ok(response)) => response,
                Ok(Err(error)) => {
                    connection.retire();
                    return Err(error).context("send KubeTEE inference on an attested connection");
                }
                Err(_) => {
                    connection.retire();
                    bail!("KubeTEE inference timed out");
                }
            };
        let (mut parts, body) = response.into_parts();
        strip_supplier_headers(&mut parts.headers);
        strip_hop_by_hop(&mut parts.headers);
        let body = Lease::new(
            Body::new(pool::SupplierBody(body)),
            connection,
            Arc::clone(&self.pool),
        );
        Ok(Response::from_parts(parts, Body::new(body)))
    }

    /// The upstream model list, narrowed to [`TARGETS`], [`IMAGE_MODELS`] and
    /// [`VIDEO_MODELS`], fetched on an attested connection.
    ///
    /// # Errors
    ///
    /// Returns an error when no attested connection is available or the list
    /// cannot be read.
    pub async fn models(&self, request: Request<Body>) -> Result<Response<Body>> {
        let mut upstream = Request::builder()
            .method(Method::GET)
            .uri(MODELS)
            .header(HOST, HOST_NAME);
        if let Some(authorization) = request.headers().get(AUTHORIZATION) {
            upstream = upstream.header(AUTHORIZATION, authorization);
        }
        let upstream = upstream
            .body(Body::empty())
            .context("build KubeTEE model list request")?;
        let mut connection = self.checkout().await?;
        connection.requests += 1;
        let result = timeout(
            self.limits.fetch_timeout,
            read_models(&mut connection.sender, upstream),
        )
        .await
        .context("KubeTEE model list fetch timed out")
        .and_then(|result| result);
        if result.is_ok() {
            self.pool.give_back(connection);
        } else {
            connection.retire();
        }
        result
    }

    /// How many idle attested connections are pooled.
    #[must_use]
    pub fn idle_connections(&self) -> usize {
        self.pool.idle()
    }

    /// A pooled connection ready for its next request, or a newly attested
    /// one when none is.
    async fn checkout(&self) -> Result<pool::Attested> {
        while let Some(mut connection) = self.pool.take() {
            let ready = timeout(READY_TIMEOUT, connection.sender.ready()).await;
            if matches!(ready, Ok(Ok(()))) && self.pool.usable(&connection) {
                return Ok(connection);
            }
            connection.retire();
        }
        let (connection, attestation, attested_at) = self.connect_and_attest().await?;
        let connection = Self::attested(connection, &attestation, attested_at);
        // Fresh connections need the same final check as pooled ones: the
        // keyset may have expired, or the release document may have withdrawn
        // the machine, while attestation was being completed.
        if !self.pool.usable(&connection) {
            connection.retire();
            bail!("KubeTEE connection expired, lost approval or closed before its first request");
        }
        Ok(connection)
    }

    fn attested(
        connection: UpstreamConnection,
        attestation: &Attestation,
        attested_at: Instant,
    ) -> pool::Attested {
        pool::Attested {
            sender: connection.sender,
            driver: connection.driver,
            attested_at,
            idle_since: None,
            expires_at: Some(attestation.keyset_not_after),
            requests: 0,
            approval: attestation.approval.clone(),
        }
    }

    async fn connect_and_attest(&self) -> Result<(UpstreamConnection, Attestation, Instant)> {
        let mut attempt = 0;
        retry_attestation(PROVIDER, || {
            let current = attempt;
            attempt += 1;
            self.connect_and_attest_once(current)
        })
        .await
    }

    async fn connect_and_attest_once(
        &self,
        attempt: usize,
    ) -> Result<(UpstreamConnection, Attestation, Instant)> {
        let mut connection =
            upstream_proxy::connect(&self.tls, PROVIDER, HOST_NAME, self.address, attempt).await?;
        match self.attest(&mut connection).await {
            Ok((attestation, attested_at)) => Ok((connection, attestation, attested_at)),
            Err(error) => {
                connection.driver.abort();
                Err(error).with_context(|| format!("attest {HOST_NAME} via {}", connection.peer))
            }
        }
    }

    async fn attest(&self, connection: &mut UpstreamConnection) -> Result<(Attestation, Instant)> {
        let attested_at = Instant::now();
        let nonce = hex::encode((self.nonce)());
        let uri: Uri = format!("/v1/attestation?nonce={nonce}")
            .parse()
            .context("build KubeTEE attestation URI")?;
        let request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(HOST, HOST_NAME)
            .body(Body::empty())
            .context("build KubeTEE attestation request")?;
        let body = timeout(self.limits.fetch_timeout, async {
            let response = connection
                .sender
                .send_request(request)
                .await
                .context("send KubeTEE attestation request")?;
            ensure!(
                response.status() == StatusCode::OK,
                "KubeTEE attestation endpoint returned {}",
                response.status()
            );
            read_body(response.into_body()).await
        })
        .await
        .context("KubeTEE attestation fetch timed out")??;
        // Keyset deadlines use UTC wall time throughout their lifetime.
        // QuoteChain's time is only the quote appraisal clock (historical in
        // offline fixtures), not a clock for live connection reuse.
        #[cfg(test)]
        let binding_leaf = self
            .tls_binding_leaf
            .as_deref()
            .unwrap_or(connection.leaf.as_ref());
        #[cfg(not(test))]
        let binding_leaf = connection.leaf.as_ref();
        let binding = evidence::BindingGuard::run(&body, &nonce, binding_leaf, (self.clock)())
            .context("kubetee.attestation.v2 binding")?;
        let payload: AttestationPayload =
            serde_json::from_slice(&body).context("decode KubeTEE attestation response")?;
        let root: Value =
            serde_json::from_slice(&body).context("decode KubeTEE attestation response")?;
        let (measurements, initdata) = self
            .verify_measurements(&payload, &root, &nonce, &binding)
            .await?;
        let (replay, approval) = if let TeeMeasurements::Snp(snp) = &measurements {
            initdata.context("SNP attestation has no verified InitData receipt")?;
            let (replay, approval) = self
                .appraise_snp_replay(snp, &body, &nonce, binding_leaf)
                .await?;
            (Some(replay), Some(approval))
        } else {
            (None, None)
        };
        binding.ensure_current((self.clock)())?;
        evidence::log_attested(&payload.pod, &measurements);
        Ok((
            Attestation {
                pod: payload.pod,
                peer: connection.peer,
                measurements,
                keyset_not_after: binding.not_after,
                replay,
                approval,
            },
            attested_at,
        ))
    }

    async fn verify_measurements(
        &self,
        payload: &AttestationPayload,
        root: &Value,
        nonce: &str,
        binding: &evidence::Binding,
    ) -> Result<(TeeMeasurements, Option<evidence::VerifiedInitData>)> {
        // Dispatch on the TEE that produced the hardware evidence (AMD SEV-SNP
        // `evidence.snp` vs an Intel TDX `quote`); the classifier fails closed
        // on any inconsistency.
        let (measurements, initdata) =
            match evidence::evidence_tee(root).context("kubetee.attestation.v2 evidence shape")? {
                evidence::EvidenceTee::Snp {
                    snp,
                    quote_report_data,
                    vm_config,
                } => {
                    let measurements = evidence::verify_attestation_snp(
                        payload,
                        &snp,
                        quote_report_data.as_deref(),
                        &vm_config,
                        nonce,
                        binding,
                        (self.clock)(),
                    )
                    .context("kubetee.attestation.v2 SNP evidence")?;
                    let TeeMeasurements::Snp(snp) = &measurements else {
                        unreachable!("the SNP classifier returned non-SNP measurements");
                    };
                    let initdata = evidence::verify_snp_vm_config(&vm_config, snp)?;
                    (measurements, Some(initdata))
                }
                evidence::EvidenceTee::Tdx { quote } => {
                    let tdx_quote =
                        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &quote)
                            .context("decode KubeTEE quote")?;
                    let (claims, now) = self.quote_chain.verify(&tdx_quote).await?;
                    (
                        TeeMeasurements::Tdx(Box::new(evidence::verify_attestation(
                            payload, nonce, &claims, now, binding,
                        )?)),
                        None,
                    )
                }
            };
        Ok((measurements, initdata))
    }

    /// Admit `snp` under the signed release document and the ARK-issued CRL.
    /// Returns the receipt of that admission and the standing approval the
    /// connection keeps.
    async fn appraise_snp_replay(
        &self,
        snp: &evidence_snp::SnpMeasurements,
        body: &[u8],
        nonce: &str,
        leaf: &[u8],
    ) -> Result<(snp_receipt::AppraisalReplay, Arc<dyn Approval>)> {
        let references = self
            .references
            .as_ref()
            .context("KubeTEE SNP reference membership is not configured")?;
        let matched = references
            .appraise_snp(snp)
            .await
            .context("KubeTEE SNP authenticated reference appraisal")?;
        let verified_at = (self.clock)();
        let crl = snp_collateral::appraise_intermediate_crl(
            &snp.intermediate,
            self.crls
                .as_deref()
                .context("KubeTEE SNP intermediate revocation is not configured")?,
            verified_at,
            &self.clock,
        )
        .await
        .context("required ARK-issued ASK intermediate revocation appraisal")?;
        let receipt = snp_receipt::AppraisalReplay {
            schema: snp_receipt::SCHEMA.to_owned(),
            verified_at,
            caller_nonce: nonce.to_owned(),
            attestation_response: body.to_vec(),
            tls_leaf_der: leaf.to_vec(),
            crl: snp_receipt::CrlReplay {
                generation: crl.generation,
                source: crl.source,
                der: crl.der,
                last_update: crl.last_update,
                next_update: crl.next_update,
            },
            reference: snp_receipt::ReferenceReplay {
                version: matched.version,
                original_document: matched.document,
                canonical_sha256: hex::encode(matched.canonical_sha256),
            },
        };
        Ok((receipt, references.approval(snp)))
    }
}

async fn read_body(body: Incoming) -> Result<Bytes> {
    Ok(Limited::new(body, BODY_LIMIT)
        .collect()
        .await
        .map_err(|error| anyhow::anyhow!("read KubeTEE response: {error}"))?
        .to_bytes())
}

async fn read_models(
    sender: &mut hyper::client::conn::http1::SendRequest<Body>,
    request: Request<Body>,
) -> Result<Response<Body>> {
    let response = sender
        .send_request(request)
        .await
        .context("send KubeTEE model list request")?;
    let (mut parts, body) = response.into_parts();
    let body = read_body(body).await?;
    strip_supplier_headers(&mut parts.headers);
    strip_hop_by_hop(&mut parts.headers);
    if parts.status != StatusCode::OK {
        return Ok(Response::from_parts(parts, Body::from(body)));
    }
    let list: Value = serde_json::from_slice(&body).context("decode KubeTEE model list")?;
    let served = serde_json::to_vec(&served_targets(&list)).context("encode model list")?;
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    Ok(Response::from_parts(parts, Body::from(served)))
}

/// The upstream model list with every entry outside [`TARGETS`],
/// [`IMAGE_MODELS`] and [`VIDEO_MODELS`] removed.
#[must_use]
pub fn served_targets(list: &Value) -> Value {
    let data = list
        .get("data")
        .and_then(Value::as_array)
        .map(|models| {
            models
                .iter()
                .filter(|model| {
                    model.get("id").and_then(Value::as_str).is_some_and(|id| {
                        TARGETS.contains(&id)
                            || IMAGE_MODELS.contains(&id)
                            || VIDEO_MODELS.contains(&id)
                    })
                })
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    serde_json::json!({"object": "list", "data": data})
}

/// Refuse anything but a chat completion for a target model. Runs before
/// any connection is used or opened.
fn validate_request(request: &Request<Body>) -> Result<&'static str> {
    ensure!(
        request.method() == Method::POST && request.uri().path() == CHAT_COMPLETIONS,
        "KubeTEE is served only at POST {CHAT_COMPLETIONS}, not {} {}",
        request.method(),
        request.uri().path()
    );
    let mut selectors = request.headers().get_all(SELECTOR_HEADER).iter();
    let (Some(selector), None) = (selectors.next(), selectors.next()) else {
        bail!("KubeTEE request needs exactly one model selector");
    };
    let selector = selector
        .to_str()
        .context("KubeTEE model selector is not ASCII")?;
    TARGETS
        .into_iter()
        .find(|target| *target == selector)
        .context("unsupported KubeTEE model selector")
}

/// Read the chat body and require its `model` to be the selected target, so
/// the model sent upstream is the one the allowlist admitted. Runs before
/// any connection is used or opened.
async fn require_body_model(request: Request<Body>, selector: &str) -> Result<Request<Body>> {
    #[derive(serde::Deserialize)]
    struct ChatModel {
        model: String,
    }
    let (parts, body) = request.into_parts();
    let body = Limited::new(body, REQUEST_LIMIT)
        .collect()
        .await
        .map_err(|error| anyhow::anyhow!("read KubeTEE chat request: {error}"))?
        .to_bytes();
    let chat: ChatModel =
        serde_json::from_slice(&body).context("KubeTEE chat request has no model")?;
    ensure!(
        chat.model == selector,
        "KubeTEE chat request names a model other than its selector"
    );
    Ok(Request::from_parts(parts, Body::from(body)))
}

fn upstream_request(mut request: Request<Body>) -> Result<Request<Body>> {
    let session_id = request_session_id(&request);
    let headers = request.headers_mut();
    headers.remove(SELECTOR_HEADER);
    strip_supplier_headers(headers);
    headers.remove(SESSION_ID_HEADER);
    if let Some(session_id) = session_id {
        headers.insert(LITELLM_SESSION_ID_HEADER, session_id);
    }
    strip_hop_by_hop(headers);
    headers.insert(HOST, HeaderValue::from_static(HOST_NAME));
    let mut request = request.map(|body| Body::new(pool::SupplierBody(body)));
    let path = request
        .uri()
        .path_and_query()
        .map_or(CHAT_COMPLETIONS, axum::http::uri::PathAndQuery::as_str);
    *request.uri_mut() = path.parse().context("encode KubeTEE upstream URI")?;
    Ok(request)
}

fn request_session_id(request: &Request<Body>) -> Option<HeaderValue> {
    let mut values = request.headers().get_all(SESSION_ID_HEADER).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let bytes = value.as_bytes();
    if bytes.len() != 64
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(*byte, b'a'..=b'f'))
    {
        return None;
    }
    Some(value.clone())
}

/// Remove every `x-kubetee-*` and `x-litellm-*` header.
pub(crate) fn strip_supplier_headers(headers: &mut HeaderMap) {
    let names = headers
        .keys()
        .filter(|name| {
            SUPPLIER_HEADER_PREFIXES
                .iter()
                .any(|prefix| name.as_str().starts_with(prefix))
        })
        .cloned()
        .collect::<Vec<_>>();
    for name in names {
        headers.remove(name);
    }
}

/// The 502 the `KubeTEE` proxy answers with when it refuses a request.
#[must_use]
pub fn error_response(error: &anyhow::Error) -> Response<Body> {
    upstream_proxy::error_response(PROVIDER, error)
}

#[cfg(test)]
mod tests;
