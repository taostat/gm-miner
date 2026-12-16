//! Attested forwarding of `KubeTEE` chat, image, video, and model-discovery requests.
//!
//! Each new connection to `llm.kubetee.ai` requires a full TLS handshake and
//! fresh attestation. The AMD SNP measurement and host data must match a
//! release pair on both GM's approved list and `KubeTEE`'s signed list. The
//! signed document must also list the chip as active. Every admitted connection
//! needs a `kubetee.attestation.v2` report-data binding, a keyset naming this
//! connection's serving key and an unexpired deadline, and a
//! `key_possession` signature under the bound key.
//!
//! Each connection serves one request at a time, up to [`pool::MAX_REQUESTS`]
//! requests within [`pool::MAX_AGE`]. The keyset, AMD certificates and CRL can
//! shorten that window. Each checkout rechecks SNP approval against the
//! cached document without a network call.

pub mod binding;
pub mod evidence;
pub mod evidence_snp;
pub mod pool;
pub mod reference;
mod snp_collateral;
mod snp_platform;
pub mod snp_receipt;
mod upload;

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use axum::body::{Body, Bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use axum::http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use chrono::{DateTime, Utc};
use futures_util::stream;
use http_body_util::{BodyExt as _, Limited};
use hyper::body::Incoming;
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout, Instant};
use tokio_rustls::TlsConnector;

use crate::attested_pool::{system_clock, Approval, Clock};
use crate::tee_evidence;
use crate::upstream_proxy::{
    self, retry_attestation, strip_hop_by_hop, UpstreamConnection, INFERENCE_TIMEOUT,
};
use evidence::AttestationPayload;
use pool::{Lease, Limits, Pool};
use upload::read_request_body;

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
pub const IMAGE_GENERATIONS: &str = "/v1/images/generations";
pub const VIDEOS: &str = "/v1/videos";

/// Every `KubeTEE` chat model gm sources, by the upstream id its route
/// names (`kubetee/<id>` in `docs/sourcing.md`).
/// The id is also the gateway model the request carries; `KubeTEE`'s chat
/// model ids end in `-tee`.
pub const TARGETS: [&str; 1] = ["moonshotai/kimi-k3.1-pro-tee"];
/// Image-generation models served on the attested upstream connection.
pub const IMAGE_MODELS: [&str; 1] = ["minimaxai/minimax-h3-image-tee"];
/// Video-generation models served on the attested upstream connection.
pub const VIDEO_MODELS: [&str; 1] = ["minimaxai/minimax-h3-tee"];

/// Header families the supplier sets that are removed in both directions.
const SUPPLIER_HEADER_PREFIXES: [&str; 2] = ["x-kubetee-", "x-litellm-"];
const BODY_LIMIT: usize = 2 * 1024 * 1024;
/// The largest request body buffered for validation.
const REQUEST_LIMIT: usize = 32 * 1024 * 1024;
const MAX_MULTIPART_FIELDS: usize = 64;
/// How long a pooled connection may take to accept its next request.
const READY_TIMEOUT: Duration = Duration::from_secs(1);
/// Maximum simultaneous new `KubeTEE` connections undergoing appraisal.
const MAX_CONCURRENT_APPRAISALS: usize = 4;
/// Bound CPU work for uploads and model lists independently of connection appraisal.
const MAX_CONCURRENT_PARSERS: usize = 4;

#[derive(Debug)]
struct LocalRequestError {
    status: StatusCode,
    message: &'static str,
}

impl fmt::Display for LocalRequestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl std::error::Error for LocalRequestError {}

fn local_error(status: StatusCode, message: &'static str) -> anyhow::Error {
    anyhow::Error::new(LocalRequestError { status, message })
}

fn bad_request(message: &'static str) -> anyhow::Error {
    local_error(StatusCode::BAD_REQUEST, message)
}

#[derive(Clone, Copy)]
enum SingleHeaderError {
    Missing,
    Multiple,
    NonAscii,
}

fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> std::result::Result<&'a str, SingleHeaderError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Err(SingleHeaderError::Missing);
    };
    if values.next().is_some() {
        return Err(SingleHeaderError::Multiple);
    }
    value.to_str().map_err(|_| SingleHeaderError::NonAscii)
}

/// What a successful attestation of one connection found.
#[derive(Clone, Debug)]
pub struct Attestation {
    pub pod: String,
    pub peer: SocketAddr,
    pub measurements: Box<evidence_snp::SnpMeasurements>,
    /// UTC deadline of the served keyset; the connection is not used after it.
    pub keyset_not_after: DateTime<Utc>,
    /// Earliest keyset, AMD certificate or CRL deadline for this connection.
    pub expires_at: DateTime<Utc>,
    /// Public inputs for offline appraisal.
    pub replay: snp_receipt::AppraisalReplay,
    approval: Arc<dyn Approval>,
}

fn snp_admission_deadline(
    keyset_not_after: DateTime<Utc>,
    certificate_not_after: DateTime<Utc>,
    crl_next_update: DateTime<Utc>,
    verified_at: DateTime<Utc>,
) -> Result<DateTime<Utc>> {
    ensure!(
        certificate_not_after > verified_at,
        "SNP certificate chain expired before final appraisal"
    );
    ensure!(
        crl_next_update > verified_at,
        "SNP intermediate CRL expired before final appraisal"
    );
    Ok(keyset_not_after
        .min(certificate_not_after)
        .min(crl_next_update))
}

#[derive(Clone)]
pub struct KubeteeVerifier {
    tls: TlsConnector,
    address: Option<SocketAddr>,
    nonce: fn() -> [u8; 32],
    limits: Limits,
    pool: Arc<Pool>,
    appraisal_slots: Arc<Semaphore>,
    upload_budget: Arc<Semaphore>,
    parser_slots: Arc<Semaphore>,
    references: Option<reference::ReferenceCache>,
    crls: Option<Arc<dyn snp_collateral::IntermediateCrlFetch>>,
    clock: Clock,
    /// Test-only peer certificate for replaying a captured keyset. Local TLS
    /// possession still uses the actual local test connection's leaf.
    #[cfg(test)]
    tls_binding_leaf: Option<Vec<u8>>,
    /// The captured SNP report predates the currently approved release. Proxy
    /// integration tests can substitute the release pair after evidence
    /// verification so they keep exercising current-reference behavior.
    #[cfg(test)]
    test_release_pair: Option<([u8; 48], [u8; 32])>,
}

impl fmt::Debug for KubeteeVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KubeteeVerifier")
            .finish_non_exhaustive()
    }
}

impl KubeteeVerifier {
    /// Build the verifier: TLS 1.3 only, `WebPKI` roots, and HTTP/1.1.
    ///
    /// # Errors
    ///
    /// Returns an error when the collateral client, document client, or TLS
    /// configuration cannot be built.
    pub fn new() -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut verifier =
            Self::from_parts(roots, None, tee_evidence::random_nonce, Limits::default());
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

    fn from_parts(
        roots: RootCertStore,
        address: Option<SocketAddr>,
        nonce: fn() -> [u8; 32],
        limits: Limits,
    ) -> Self {
        let mut config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        let clock = system_clock();
        Self {
            tls: TlsConnector::from(Arc::new(config)),
            address,
            nonce,
            limits,
            pool: Arc::new(Pool::with_clock(limits.pool_limits(), Arc::clone(&clock))),
            appraisal_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_APPRAISALS)),
            upload_budget: Arc::new(Semaphore::new(upload::BUDGET_MIB)),
            parser_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_PARSERS)),
            references: None,
            crls: None,
            clock,
            #[cfg(test)]
            tls_binding_leaf: None,
            #[cfg(test)]
            test_release_pair: None,
        }
    }

    /// Attest one new connection, sending no inference, and close it.
    ///
    /// # Errors
    ///
    /// Returns an error when every attempt to connect and attest fails.
    pub async fn preflight(&self) -> Result<Attestation> {
        let (connection, attestation) = self.connect_and_attest().await?;
        connection.close(PROVIDER).await?;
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
        let kind = validate_request(&request)?;
        let selector = validate_selector(&request, kind)?;
        let request = timeout(
            self.limits.request_read_timeout,
            validate_request_body(
                request,
                kind,
                selector,
                &self.upload_budget,
                &self.parser_slots,
            ),
        )
        .await
        .map_err(|_| {
            local_error(
                StatusCode::REQUEST_TIMEOUT,
                "KubeTEE request body read timed out",
            )
        })??;
        let upstream = upstream_request(request, kind)?;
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
        reject_redirect(response.status())?;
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

    /// Fetch the upstream model list on an attested connection and retain
    /// only the compiled chat, image and video models.
    ///
    /// # Errors
    ///
    /// Returns an error when no attested connection is available or the list
    /// cannot be read.
    pub async fn models(&self, request: Request<Body>) -> Result<Response<Body>> {
        ensure_models_request(&request)?;
        let (parts, body) = request.into_parts();
        timeout(self.limits.request_read_timeout, require_empty_body(body))
            .await
            .map_err(|_| {
                local_error(
                    StatusCode::REQUEST_TIMEOUT,
                    "KubeTEE model-list request body read timed out",
                )
            })??;
        let mut upstream = Request::builder()
            .method(Method::GET)
            .uri(MODELS)
            .header(HOST, HOST_NAME);
        if let Some(authorization) = parts.headers.get(AUTHORIZATION) {
            upstream = upstream.header(AUTHORIZATION, authorization);
        }
        let upstream = upstream
            .body(Body::empty())
            .context("build KubeTEE model list request")?;
        let mut connection = self.checkout().await?;
        connection.requests += 1;
        let result = timeout(
            self.limits.fetch_timeout,
            read_models(&mut connection.sender, upstream, &self.parser_slots),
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
        let (connection, _) = self.connect_and_attest().await?;
        // Fresh connections need the same final check as pooled ones: the
        // keyset may have expired, or the release document may have withdrawn
        // the machine, while attestation was being completed.
        if !self.pool.usable(&connection) {
            connection.retire();
            bail!("KubeTEE connection expired, lost approval or closed before its first request");
        }
        Ok(connection)
    }

    async fn connect_and_attest(&self) -> Result<(pool::Attested, Attestation)> {
        let slot = Arc::clone(&self.appraisal_slots)
            .try_acquire_owned()
            .map_err(|_| {
                local_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "KubeTEE concurrent attestation limit reached",
                )
            })?;
        let slot = Arc::new(slot);
        let mut attempt = 0;
        retry_attestation(PROVIDER, || {
            let current = attempt;
            attempt += 1;
            self.connect_and_attest_once(current, Arc::clone(&slot))
        })
        .await
    }

    async fn connect_and_attest_once(
        &self,
        attempt: usize,
        slot: Arc<OwnedSemaphorePermit>,
    ) -> Result<(pool::Attested, Attestation)> {
        let connection =
            upstream_proxy::connect(&self.tls, PROVIDER, HOST_NAME, self.address, attempt).await?;
        self.attest_connection(connection, slot).await
    }

    async fn attest_connection(
        &self,
        upstream: UpstreamConnection,
        slot: Arc<OwnedSemaphorePermit>,
    ) -> Result<(pool::Attested, Attestation)> {
        // Own the driver before the first await so cancellation and failure
        // both abort it. Only a completed appraisal can return it to checkout.
        let peer = upstream.peer;
        let mut connection = pool::Attested {
            sender: upstream.sender,
            driver: upstream.driver,
            attested_at: Instant::now(),
            idle_since: None,
            expires_at: None,
            requests: 0,
            approval: None,
        };
        let attestation = self
            .attest(&mut connection.sender, upstream.leaf.as_ref(), peer, slot)
            .await
            .with_context(|| format!("attest {HOST_NAME} via {peer}"))?;
        connection.expires_at = Some(attestation.expires_at);
        connection.approval = Some(Arc::clone(&attestation.approval));
        Ok((connection, attestation))
    }

    async fn attest(
        &self,
        sender: &mut hyper::client::conn::http1::SendRequest<Body>,
        binding_leaf: &[u8],
        peer: SocketAddr,
        slot: Arc<OwnedSemaphorePermit>,
    ) -> Result<Attestation> {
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
            let response = sender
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
        #[cfg(test)]
        let binding_leaf = self.tls_binding_leaf.as_deref().unwrap_or(binding_leaf);
        let clock = Arc::clone(&self.clock);
        let leaf = binding_leaf.to_vec();
        let (pod, binding, measurements) = {
            let body = body.clone();
            let nonce = nonce.clone();
            let slot = Arc::clone(&slot);
            upstream_proxy::blocking(move || {
                // A cancelled async caller cannot stop an already running
                // blocking job. Keep counting it against the appraisal cap.
                let _slot = slot;
                let binding = evidence::BindingGuard::run(&body, &nonce, &leaf, clock())
                    .context("kubetee.attestation.v2 binding")?;
                let payload: AttestationPayload =
                    serde_json::from_slice(&body).context("decode KubeTEE attestation response")?;
                let root: Value =
                    serde_json::from_slice(&body).context("decode KubeTEE attestation response")?;
                let measurements =
                    evidence::verify_attestation_snp(&payload, &root, &nonce, &binding, clock())
                        .context("kubetee.attestation.v2 SNP evidence")?;
                Ok((payload.pod, binding, measurements))
            })
            .await?
        };
        #[cfg(test)]
        let measurements = tests::with_release_pair(measurements, self.test_release_pair);
        let (replay, approval) = self
            .appraise_snp_replay(&measurements, &body, &nonce, binding_leaf, slot)
            .await?;
        binding.ensure_current(replay.verified_at)?;
        let expires_at = snp_admission_deadline(
            binding.not_after,
            measurements.intermediate.not_after,
            replay.crl.next_update,
            replay.verified_at,
        )?;
        evidence::log_attested(&pod, &measurements, replay.reference.version);
        Ok(Attestation {
            pod,
            peer,
            measurements,
            keyset_not_after: binding.not_after,
            expires_at,
            replay,
            approval,
        })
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
        slot: Arc<OwnedSemaphorePermit>,
    ) -> Result<(snp_receipt::AppraisalReplay, Arc<dyn Approval>)> {
        let references = self
            .references
            .as_ref()
            .context("KubeTEE SNP reference membership is not configured")?;
        references
            .ensure_snp(snp)
            .await
            .context("KubeTEE SNP authenticated reference appraisal")?;
        let (crl, verified_at) = snp_collateral::appraise_intermediate_crl(
            &snp.intermediate,
            self.crls
                .as_deref()
                .context("KubeTEE SNP intermediate revocation is not configured")?,
            &self.clock,
            slot,
        )
        .await
        .context("required ARK-issued ASK intermediate revocation appraisal")?;
        let matched = references
            .appraise_at(snp, verified_at)
            .context("KubeTEE SNP final reference appraisal")?;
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
    let mut body = Limited::new(body, BODY_LIMIT);
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| anyhow::anyhow!("read KubeTEE response: {error}"))?;
        if let Ok(data) = frame.into_data() {
            bytes.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(bytes))
}

// Hyper does not follow redirects, but a downstream client could repeat a
// submitted job if the verifier relayed the supplier's redirect response.
fn reject_redirect(status: StatusCode) -> Result<()> {
    if status.is_redirection() && status != StatusCode::NOT_MODIFIED {
        return Err(local_error(
            StatusCode::BAD_GATEWAY,
            "KubeTEE upstream returned a redirect",
        ));
    }
    Ok(())
}

async fn read_models(
    sender: &mut hyper::client::conn::http1::SendRequest<Body>,
    request: Request<Body>,
    parser_slots: &Arc<Semaphore>,
) -> Result<Response<Body>> {
    let response = sender
        .send_request(request)
        .await
        .context("send KubeTEE model list request")?;
    reject_redirect(response.status())?;
    let (mut parts, body) = response.into_parts();
    // This GET is unconditional and never requests a range. Only a complete
    // catalog can be narrowed. Preserve supplier error responses for callers.
    let supplier_error = parts.status.is_client_error() || parts.status.is_server_error();
    if parts.status != StatusCode::OK && !supplier_error {
        return Err(invalid_model_list());
    }
    let body = read_body(body).await?;
    strip_supplier_headers(&mut parts.headers);
    strip_hop_by_hop(&mut parts.headers);
    if supplier_error {
        return Ok(Response::from_parts(parts, Body::from(body)));
    }
    let slot = parser_slot(parser_slots).await?;
    let served = upstream_proxy::blocking(move || {
        let _slot = slot;
        let list =
            crate::strict_json::parse_unique_json(&body).map_err(|_| invalid_model_list())?;
        // Narrowing drops envelope metadata. Do not lose a supplier error
        // or advertise the first page as the complete set of served models.
        if !matches!(list.get("has_more"), None | Some(Value::Bool(false)))
            || list.get("error").is_some_and(|error| !error.is_null())
        {
            return Err(invalid_model_list());
        }
        // Filtering an invalid entry would turn a supplier format error
        // into a successful empty or incomplete catalog.
        let models = list
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(invalid_model_list)?;
        if models.iter().any(|model| model_id(model).is_none()) {
            return Err(invalid_model_list());
        }
        serde_json::to_vec(&served_targets(&list)).context("encode model list")
    })
    .await?;
    // The filtered JSON has different bytes and changes with the miner image.
    for name in [
        "content-length",
        "content-range",
        "accept-ranges",
        "etag",
        "last-modified",
        "content-md5",
        "digest",
        "content-digest",
        "repr-digest",
    ] {
        parts.headers.remove(name);
    }
    parts
        .headers
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(Response::from_parts(parts, Body::from(served)))
}

fn invalid_model_list() -> anyhow::Error {
    local_error(StatusCode::BAD_GATEWAY, "Invalid KubeTEE model list")
}

fn model_id(model: &Value) -> Option<&str> {
    model.get("id")?.as_str().filter(|id| !id.trim().is_empty())
}

/// Whether discovery and the endpoint preflight recognise this upstream id.
#[must_use]
pub fn is_served_model(id: &str) -> bool {
    TARGETS.contains(&id) || IMAGE_MODELS.contains(&id) || VIDEO_MODELS.contains(&id)
}

/// The upstream model list with every entry outside the verified chat and
/// media model lists removed.
#[must_use]
pub fn served_targets(list: &Value) -> Value {
    let data = list
        .get("data")
        .and_then(Value::as_array)
        .map(|models| {
            models
                .iter()
                .filter(|model| model_id(model).is_some_and(is_served_model))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    serde_json::json!({"object": "list", "data": data})
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestKind {
    Chat,
    ImageGeneration,
    VideoCreate,
    VideoRead,
}

#[derive(serde::Deserialize)]
struct ModelField {
    model: String,
}

impl RequestKind {
    const fn models(self) -> &'static [&'static str] {
        match self {
            Self::Chat => &TARGETS,
            Self::ImageGeneration => &IMAGE_MODELS,
            Self::VideoCreate | Self::VideoRead => &VIDEO_MODELS,
        }
    }
}

/// Refuse every method/path shape outside the verifier's public surface.
/// Runs before any connection is used or opened.
fn validate_request(request: &Request<Body>) -> Result<RequestKind> {
    let method = request.method();
    let path = request.uri().path();
    let kind = match (method, path) {
        (&Method::POST, CHAT_COMPLETIONS) => RequestKind::Chat,
        (&Method::POST, IMAGE_GENERATIONS) => RequestKind::ImageGeneration,
        (&Method::POST, VIDEOS) => RequestKind::VideoCreate,
        (&Method::GET, path) => video_read_kind(path)
            .ok_or_else(|| bad_request("unsupported KubeTEE request method or path"))?,
        _ => return Err(bad_request("unsupported KubeTEE request method or path")),
    };
    if kind != RequestKind::Chat && request.uri().query().is_some() {
        return Err(bad_request(
            "KubeTEE media paths do not accept query parameters",
        ));
    }
    Ok(kind)
}

fn video_read_kind(path: &str) -> Option<RequestKind> {
    let suffix = path.strip_prefix("/v1/videos/")?;
    let mut segments = suffix.split('/');
    let id = segments.next()?;
    if !safe_video_id(id) {
        return None;
    }
    match (segments.next(), segments.next()) {
        (None | Some("content"), None) => Some(RequestKind::VideoRead),
        _ => None,
    }
}

fn safe_video_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn ensure_models_request(request: &Request<Body>) -> Result<()> {
    if request.method() != Method::GET
        || request.uri().path() != MODELS
        || request.uri().query().is_some()
    {
        return Err(bad_request("unsupported KubeTEE model-list request shape"));
    }
    Ok(())
}

/// Validate the one Envoy-selected model against the request's route class.
/// The returned value is static so the request can then be moved into the
/// bounded body validator.
fn validate_selector(request: &Request<Body>, kind: RequestKind) -> Result<&'static str> {
    let selector = single_header(request.headers(), SELECTOR_HEADER).map_err(|error| {
        bad_request(match error {
            SingleHeaderError::Missing | SingleHeaderError::Multiple => {
                "KubeTEE request needs exactly one model selector"
            }
            SingleHeaderError::NonAscii => "KubeTEE model selector must be ASCII",
        })
    })?;
    kind.models()
        .iter()
        .copied()
        .find(|target| *target == selector)
        .ok_or_else(|| bad_request("missing or unsupported KubeTEE source model"))
}

async fn parser_slot(slots: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit> {
    Arc::clone(slots)
        .acquire_owned()
        .await
        .context("KubeTEE parser unavailable")
}

/// Read a bounded request body and require its model field to match the
/// selector admitted for this route. Runs before any upstream connection is
/// used or opened.
async fn validate_request_body(
    request: Request<Body>,
    kind: RequestKind,
    selector: &'static str,
    budget: &Arc<Semaphore>,
    parser_slots: &Arc<Semaphore>,
) -> Result<Request<Body>> {
    let (parts, body) = request.into_parts();
    if kind == RequestKind::VideoRead {
        require_empty_body(body).await?;
        return Ok(Request::from_parts(parts, Body::empty()));
    }
    if kind == RequestKind::ImageGeneration {
        require_json_content_type(&parts.headers)?;
    }
    let body = read_request_body(body, budget).await?;
    let slot = parser_slot(parser_slots).await?;
    let multipart_copy = (kind == RequestKind::VideoCreate)
        .then(|| upload::reserve_multipart_copy(budget, body.len()))
        .transpose()?;
    // Both parsers consume already-buffered bytes. Even multer's async
    // stream is immediately ready, so it can spend a whole poll parsing
    // 32 MiB. Keep the slot and buffers with the job through cancellation.
    upstream_proxy::blocking(move || {
        let _slot = slot;
        if let Some(_copy) = multipart_copy {
            tokio::runtime::Handle::current().block_on(require_multipart_model(
                &parts.headers,
                body.clone(),
                selector,
            ))?;
        } else {
            require_json_model(&body, selector)?;
        }
        Ok(Request::from_parts(parts, Body::from(body)))
    })
    .await
}

fn require_json_model(body: &[u8], selector: &str) -> Result<()> {
    // Serde also decodes structs from positional arrays. The API requires an
    // object with a named model field.
    if !body.trim_ascii_start().starts_with(b"{") {
        return Err(bad_request("KubeTEE request body must be a JSON object"));
    }
    let parsed: ModelField = serde_json::from_slice(body)
        .map_err(|_| bad_request("KubeTEE request body must contain one JSON model field"))?;
    if parsed.model != selector {
        return Err(bad_request(
            "KubeTEE request body model does not match its admitted selector",
        ));
    }
    Ok(())
}

async fn require_empty_body(mut body: Body) -> Result<()> {
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| bad_request("KubeTEE request body could not be read"))?;
        if frame.data_ref().is_some_and(|data| !data.is_empty()) {
            return Err(bad_request("KubeTEE GET requests must have an empty body"));
        }
    }
    Ok(())
}

fn require_json_content_type(headers: &HeaderMap) -> Result<()> {
    let value = single_header(headers, CONTENT_TYPE.as_str()).map_err(|error| {
        bad_request(match error {
            SingleHeaderError::Missing => "KubeTEE image generation requires application/json",
            SingleHeaderError::Multiple => {
                "KubeTEE image generation requires one Content-Type header"
            }
            SingleHeaderError::NonAscii => "KubeTEE image Content-Type must be ASCII",
        })
    })?;
    if !value
        .split(';')
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(bad_request(
            "KubeTEE image generation requires application/json",
        ));
    }
    Ok(())
}

async fn require_multipart_model(headers: &HeaderMap, body: Bytes, selector: &str) -> Result<()> {
    let content_type = single_header(headers, CONTENT_TYPE.as_str()).map_err(|error| {
        bad_request(match error {
            SingleHeaderError::Missing => "KubeTEE video creation requires multipart/form-data",
            SingleHeaderError::Multiple => {
                "KubeTEE video creation requires one Content-Type header"
            }
            SingleHeaderError::NonAscii => "KubeTEE video Content-Type must be ASCII",
        })
    })?;
    let boundary = multer::parse_boundary(content_type)
        .map_err(|_| bad_request("KubeTEE video creation requires a valid multipart boundary"))?;
    let chunks = stream::once(std::future::ready(Ok::<Bytes, std::io::Error>(body)));
    let limits = multer::SizeLimit::new().for_field("model", selector.len() as u64);
    let mut multipart = multer::Multipart::with_constraints(
        chunks,
        boundary,
        multer::Constraints::new().size_limit(limits),
    );
    let mut has_model = false;
    let mut fields = 0;
    loop {
        let Some(mut field) = multipart
            .next_field()
            .await
            .map_err(|_| bad_request("KubeTEE video multipart body is malformed"))?
        else {
            break;
        };
        fields += 1;
        if fields > MAX_MULTIPART_FIELDS {
            return Err(bad_request(
                "KubeTEE video request has too many form fields",
            ));
        }
        if field.name() == Some("model") {
            if has_model || field.file_name().is_some() {
                return Err(bad_request(
                    "KubeTEE video request needs one text model field",
                ));
            }
            let value = field
                .bytes()
                .await
                .map_err(|_| bad_request("KubeTEE video model field is invalid"))?;
            if value != selector.as_bytes() {
                return Err(bad_request(
                    "KubeTEE video body model does not match its admitted selector",
                ));
            }
            has_model = true;
        } else {
            while field
                .chunk()
                .await
                .map_err(|_| bad_request("KubeTEE video multipart body is malformed"))?
                .is_some()
            {}
        }
    }
    if !has_model {
        return Err(bad_request(
            "KubeTEE video request is missing its model field",
        ));
    }
    Ok(())
}

fn upstream_request(mut request: Request<Body>, kind: RequestKind) -> Result<Request<Body>> {
    let session_id = (kind == RequestKind::Chat)
        .then(|| request_session_id(&request))
        .flatten();
    let headers = request.headers_mut();
    headers.remove(SELECTOR_HEADER);
    strip_supplier_headers(headers);
    headers.remove(SESSION_ID_HEADER);
    if let Some(session_id) = session_id {
        headers.insert(LITELLM_SESSION_ID_HEADER, session_id);
    }
    strip_hop_by_hop(headers);
    headers.insert(HOST, HeaderValue::from_static(HOST_NAME));
    let path = request
        .uri()
        .path_and_query()
        .map_or(CHAT_COMPLETIONS, axum::http::uri::PathAndQuery::as_str);
    *request.uri_mut() = path.parse().context("encode KubeTEE upstream URI")?;
    Ok(request)
}

fn request_session_id(request: &Request<Body>) -> Option<HeaderValue> {
    let value = single_header(request.headers(), SESSION_ID_HEADER).ok()?;
    let bytes = value.as_bytes();
    if bytes.len() != 64
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(*byte, b'a'..=b'f'))
    {
        return None;
    }
    HeaderValue::from_str(value).ok()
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

/// Local request errors return 4xx, local saturation 503 and upstream failures or redirects 502.
#[must_use]
pub fn error_response(error: &anyhow::Error) -> Response<Body> {
    if let Some(rejection) = error.downcast_ref::<LocalRequestError>() {
        return Response::builder()
            .status(rejection.status)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"error": rejection.message}).to_string(),
            ))
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }
    upstream_proxy::error_response(PROVIDER, error)
}

#[cfg(test)]
mod tests;
