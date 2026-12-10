//! The NEAR verifier: every NEAR request goes to the NEAR AI Cloud gateway
//! (`cloud-api.near.ai`) as an E2EE v4 envelope sealed to a model key that
//! attestd verified itself, and only the authenticated decrypted answer
//! comes back.
//!
//! Each pooled TLS connection is attested before use: the gateway's TDX
//! report must bind the live TLS key and a fresh nonce. The same report lists
//! the model replicas; their key is used only after their TDX, RTMR3, pinned
//! launcher and OS image, compose-manager and NVIDIA evidence pass (see
//! `evidence`). There is no plaintext path to NEAR, and no request is
//! re-sent once any byte of it has been written.

mod e2ee;
mod error;
mod evidence;
mod receipt;
mod response;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use axum::body::{to_bytes, Body, Bytes};
use axum::http::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_TYPE, HOST};
use axum::http::{HeaderValue, Method, Request, Response, StatusCode, Uri};
use dcap_qvl::collateral::CollateralClient;
use futures_util::StreamExt as _;
use http_body_util::{BodyExt as _, Limited};
use hyper::client::conn::http1::SendRequest;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};
use tokio_rustls::TlsConnector;
use tracing::{error, info, warn};

use crate::attested_pool::{Attested, Lease, Pool, MAX_AGE};
use crate::tee_evidence::{self, nras};
use crate::upstream_proxy::{self, retry_attestation};

pub use error::NearError;

use e2ee::{Envelope, ModelKey, SealedRequest};
use evidence::{ModelAttestation, QuoteFields, Report};
use response::StreamDecryptor;

pub const SELECTOR_HEADER: &str = "x-gm-upstream-model";
pub const GATEWAY_HOST: &str = "cloud-api.near.ai";
const PROVIDER: &str = "NEAR";
const ATTESTATION_LIMIT: usize = 16 * 1024 * 1024;
const ATTESTATION_TIMEOUT: Duration = Duration::from_secs(120);
// Match the Envoy route timeout: non-streaming inference may not return
// response headers until generation completes.
const INFERENCE_TIMEOUT: Duration = Duration::from_secs(1800);
const READY_TIMEOUT: Duration = Duration::from_secs(1);
const CHAT_COMPLETIONS: &str = "/v1/chat/completions";
const IMAGES_GENERATIONS: &str = "/v1/images/generations";
// Hex doubles the sealed JSON, which for images carries base64 pictures.
const MAX_RESPONSE_BYTES: usize = 160 * 1024 * 1024;
const ERROR_BODY_LIMIT: usize = 64 * 1024;
const ERROR_BODY_WAIT: Duration = Duration::from_secs(2);
const RECEIPT_BODY_LIMIT: usize = 64 * 1024;
const RECEIPT_DELAYS: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];
const MAX_RECEIPT_AUDITS: usize = 4;
// NEAR's documented answers when the pinned key no longer serves the model.
const KEY_RETIRED_CODES: [&str; 2] = ["stale_model_key", "ephemeral_replica_unavailable"];

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct NearTarget {
    pub model: &'static str,
    pub path: &'static str,
}

pub const TARGETS: [NearTarget; 3] = [
    NearTarget {
        model: "Qwen/Qwen3.8-27B",
        path: CHAT_COMPLETIONS,
    },
    NearTarget {
        model: "z-ai/glm-5.3-flash",
        path: CHAT_COMPLETIONS,
    },
    NearTarget {
        model: "black-forest-labs/FLUX.2-klein-4B",
        path: IMAGES_GENERATIONS,
    },
];

impl NearTarget {
    fn chat(self) -> bool {
        self.path == CHAT_COMPLETIONS
    }
}

#[must_use]
pub fn target_for_model(model: &str) -> Option<NearTarget> {
    TARGETS.iter().copied().find(|target| target.model == model)
}

#[derive(Debug)]
struct AttestationOnlyServerVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl AttestationOnlyServerVerifier {
    fn new() -> Self {
        Self {
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

// The gateway's TDX report is the only trust root for its TLS key: the
// certificate is accepted here and its SPKI must equal the attested one.
impl ServerCertVerifier for AttestationOnlyServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[derive(Clone, Copy)]
struct CachedKey {
    key: ModelKey,
    verified_at: Instant,
}

type KeySlot = tokio::sync::Mutex<Option<CachedKey>>;

#[derive(Clone)]
pub struct NearVerifier {
    tls: TlsConnector,
    collateral: CollateralClient,
    nras: nras::NrasClient,
    pools: Arc<HashMap<NearTarget, Arc<Pool>>>,
    keys: Arc<HashMap<NearTarget, KeySlot>>,
    revoked: Arc<Mutex<HashSet<[u8; 32]>>>,
    audits: Arc<Semaphore>,
    receipt_delays: &'static [Duration],
    #[cfg(test)]
    test_factory: Option<Arc<tests::LocalConnectionFactory>>,
}

impl fmt::Debug for NearVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NearVerifier")
            .finish_non_exhaustive()
    }
}

/// A buyer request admitted for one target, read in full.
struct Prepared {
    target: NearTarget,
    authorization: HeaderValue,
    body: Bytes,
    stream: bool,
}

impl NearVerifier {
    /// Build the TLS, Intel collateral, and NVIDIA verification clients.
    ///
    /// # Errors
    ///
    /// Returns an error when a verification client cannot be configured.
    pub fn new() -> Result<Self> {
        let tls_config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AttestationOnlyServerVerifier::new()))
            .with_no_client_auth();
        Ok(Self {
            tls: TlsConnector::from(Arc::new(tls_config)),
            collateral: tee_evidence::collateral_client()?,
            nras: nras::NrasClient::new()?,
            pools: Arc::new(
                TARGETS
                    .into_iter()
                    .map(|target| (target, Arc::new(Pool::default())))
                    .collect(),
            ),
            keys: Arc::new(
                TARGETS
                    .into_iter()
                    .map(|target| (target, KeySlot::default()))
                    .collect(),
            ),
            revoked: Arc::default(),
            audits: Arc::new(Semaphore::new(MAX_RECEIPT_AUDITS)),
            receipt_delays: &RECEIPT_DELAYS,
            #[cfg(test)]
            test_factory: None,
        })
    }

    /// Verify the gateway and every model replica for `target` without
    /// sending inference.
    ///
    /// # Errors
    ///
    /// Returns an error for any connection or attestation failure.
    pub async fn preflight(&self, target: NearTarget) -> Result<()> {
        self.forget_key(target).await;
        finish_preflight(self.connect_and_attest(target).await?).await
    }

    /// [`Self::preflight`] with the TCP connection pinned to an
    /// operator-selected gateway IP. TLS SNI, HTTP Host and every attestation
    /// binding still use the compiled gateway identity.
    ///
    /// # Errors
    ///
    /// Returns an error for any connection or attestation failure.
    pub async fn preflight_at(&self, target: NearTarget, ip: IpAddr) -> Result<()> {
        self.forget_key(target).await;
        finish_preflight(self.connect_and_attest_once(target, Some(ip), 0).await?).await
    }

    /// Serve one request; every failure becomes a response naming its cause.
    pub async fn forward(&self, request: Request<Body>) -> Response<Body> {
        self.try_forward(request)
            .await
            .unwrap_or_else(NearError::into_response)
    }

    #[must_use]
    pub fn idle_connections(&self, target: NearTarget) -> usize {
        self.pools.get(&target).map_or(0, |pool| pool.idle())
    }

    async fn try_forward(&self, request: Request<Body>) -> Result<Response<Body>, NearError> {
        let prepared = prepare(request).await?;
        let target = prepared.target;
        let pool = self.pool_for(target).map_err(NearError::Attestation)?;
        let (connection, key) = self
            .checkout(target, &pool, "fresh NEAR connection")
            .await
            .map_err(NearError::Attestation)?;
        let (connection, key, sealed, response) =
            self.send(&prepared, &pool, connection, key).await?;
        let status = response.status();
        if let Some(served_by) = response.headers().get("x-serving-provider") {
            if served_by != "near" {
                warn!(model = target.model, served_by = ?served_by, "NEAR gateway reports another provider");
            }
        }
        let body = Lease::new(Body::new(response.into_body()), connection, pool);
        if status != StatusCode::OK {
            return Err(self.upstream_error(target, status, body).await);
        }
        let audit = receipt::Expected {
            model: target.model,
            key,
            request_hash: Sha256::digest(&sealed.body).into(),
        };
        if prepared.stream {
            return Ok(self.stream_response(body, sealed, audit, prepared.authorization));
        }
        let bytes = to_bytes(Body::new(body), MAX_RESPONSE_BYTES)
            .await
            .map_err(|error| {
                NearError::Transport(anyhow::anyhow!("read NEAR response: {error}"))
            })?;
        let (json, id) =
            response::open_complete(&sealed.opener, &bytes, target.model, target.chat())
                .map_err(NearError::BadResponse)?;
        if let (true, Some(id)) = (target.chat(), id) {
            self.spawn_receipt_audit(id, audit, prepared.authorization);
        }
        Ok(json_response(json))
    }

    // Only a request Hyper returned unserialized is sent again, on a freshly
    // attested connection, sealed anew to the key verified there.
    async fn send(
        &self,
        prepared: &Prepared,
        pool: &Arc<Pool>,
        mut connection: Attested,
        key: ModelKey,
    ) -> Result<
        (
            Attested,
            ModelKey,
            SealedRequest,
            Response<hyper::body::Incoming>,
        ),
        NearError,
    > {
        let (sealed, request) = sealed_request(prepared, &key)?;
        #[cfg(test)]
        self.before_inference().await;
        connection.requests += 1;
        let source = match send_inference(&mut connection.sender, request).await {
            Ok(response) => return Ok((connection, key, sealed, response)),
            Err(InferenceSendError::Unsent(source)) => source,
            Err(InferenceSendError::Failed(error)) => {
                connection.retire();
                return Err(NearError::Transport(error));
            }
        };
        connection.retire();
        let (mut retry, key) = self
            .fresh_connection(prepared.target, pool, "fresh NEAR retry connection")
            .await
            .map_err(|error| {
                NearError::Attestation(error.context(format!(
                    "freshly attest NEAR connection after unsent request: {source:#}"
                )))
            })?;
        let (sealed, request) = sealed_request(prepared, &key)?;
        #[cfg(test)]
        self.before_inference().await;
        retry.requests += 1;
        match send_inference(&mut retry.sender, request).await {
            Ok(response) => Ok((retry, key, sealed, response)),
            Err(InferenceSendError::Unsent(error) | InferenceSendError::Failed(error)) => {
                retry.retire();
                Err(NearError::Transport(error.context(format!(
                    "fresh NEAR inference retry after unsent request: {source:#}"
                ))))
            }
        }
    }

    async fn upstream_error(
        &self,
        target: NearTarget,
        status: StatusCode,
        body: Lease,
    ) -> NearError {
        let detail = timeout(
            ERROR_BODY_WAIT,
            Limited::new(body, ERROR_BODY_LIMIT).collect(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();
        let detail = String::from_utf8_lossy(&detail);
        if status == StatusCode::CONFLICT
            && KEY_RETIRED_CODES.iter().any(|code| detail.contains(code))
        {
            warn!(
                model = target.model,
                "NEAR retired the pinned model key; re-attesting"
            );
            self.forget_key(target).await;
        }
        NearError::Upstream { status }
    }

    fn stream_response(
        &self,
        body: Lease,
        sealed: SealedRequest,
        audit: receipt::Expected,
        authorization: HeaderValue,
    ) -> Response<Body> {
        let decryptor = StreamDecryptor::new(sealed.opener, audit.model);
        let verifier = self.clone();
        let state = Some((
            body.into_data_stream(),
            decryptor,
            Some((audit, authorization)),
        ));
        let events = futures_util::stream::unfold(state, move |state| {
            let verifier = verifier.clone();
            async move {
                let (mut upstream, mut decryptor, mut audit) = state?;
                loop {
                    let outcome = match upstream.next().await {
                        Some(Ok(bytes)) => decryptor.feed(&bytes).map(Some),
                        Some(Err(error)) => Err(anyhow::anyhow!("read NEAR stream: {error}")),
                        None => decryptor.finish().map(|()| None),
                    };
                    match outcome {
                        Ok(Some(output)) if output.is_empty() => {}
                        Ok(Some(output)) => {
                            return Some((
                                Ok(Bytes::from(output)),
                                Some((upstream, decryptor, audit)),
                            ))
                        }
                        Ok(None) => {
                            if let (Some((expected, authorization)), Some(id)) =
                                (audit.take(), decryptor.id())
                            {
                                verifier.spawn_receipt_audit(
                                    id.to_owned(),
                                    expected,
                                    authorization,
                                );
                            }
                            return None;
                        }
                        Err(error) => {
                            warn!(cause = %format!("{error:#}"), "NEAR stream aborted");
                            return Some((Err(std::io::Error::other(format!("{error:#}"))), None));
                        }
                    }
                }
            }
        });
        let mut response = Response::new(Body::from_stream(events));
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        response
    }

    fn pool_for(&self, target: NearTarget) -> Result<Arc<Pool>> {
        self.pools
            .get(&target)
            .cloned()
            .with_context(|| format!("no NEAR connection pool for {}", target.model))
    }

    async fn checkout(
        &self,
        target: NearTarget,
        pool: &Arc<Pool>,
        fresh: &str,
    ) -> Result<(Attested, ModelKey)> {
        while let Some(mut connection) = pool.take() {
            if wait_for_readiness(&mut connection.sender).await.is_ok() && pool.usable(&connection)
            {
                if let Some(key) = self.current_key(target).await {
                    return Ok((connection, key));
                }
            }
            connection.retire();
        }
        self.fresh_connection(target, pool, fresh).await
    }

    async fn fresh_connection(
        &self,
        target: NearTarget,
        pool: &Arc<Pool>,
        what: &str,
    ) -> Result<(Attested, ModelKey)> {
        let mut connection = self.connect_and_attest(target).await?;
        if let Err(error) = wait_for_readiness(&mut connection.sender).await {
            connection.retire();
            return Err(error.context(format!("{what} is not ready")));
        }
        if !pool.usable(&connection) {
            connection.retire();
            bail!("{what} expired or closed before inference");
        }
        let Some(key) = self.current_key(target).await else {
            connection.retire();
            bail!("NEAR model key expired before inference");
        };
        Ok((connection, key))
    }

    async fn connect_and_attest(&self, target: NearTarget) -> Result<Attested> {
        let mut attempt = 0;
        retry_attestation(PROVIDER, || {
            let current_attempt = attempt;
            attempt += 1;
            self.connect_and_attest_once(target, None, current_attempt)
        })
        .await
    }

    async fn connect_and_attest_once(
        &self,
        target: NearTarget,
        ip: Option<IpAddr>,
        attempt: usize,
    ) -> Result<Attested> {
        let (sender, driver, live_spki, peer) = self.connect(ip, attempt).await?;
        let mut connection = Attested {
            sender,
            driver,
            attested_at: Instant::now(),
            idle_since: None,
            expires_at: None,
            requests: 0,
        };
        self.attest(&mut connection.sender, target, &live_spki)
            .await
            .with_context(|| format!("attest {GATEWAY_HOST} for {} via {peer}", target.model))?;
        #[cfg(test)]
        if let Some(factory) = &self.test_factory {
            factory.after_attestation().await;
        }
        Ok(connection)
    }

    async fn connect(
        &self,
        ip: Option<IpAddr>,
        attempt: usize,
    ) -> Result<(
        SendRequest<Body>,
        JoinHandle<Result<(), hyper::Error>>,
        [u8; 32],
        SocketAddr,
    )> {
        #[cfg(test)]
        if let Some(factory) = &self.test_factory {
            return factory.connect(&self.tls, ip).await;
        }

        let connection = upstream_proxy::connect(
            &self.tls,
            PROVIDER,
            GATEWAY_HOST,
            ip.map(|ip| SocketAddr::new(ip, 443)),
            attempt,
        )
        .await?;
        let live_spki = tee_evidence::spki_sha256(connection.leaf.as_ref())
            .context("hash NEAR gateway TLS certificate key")?;
        Ok((
            connection.sender,
            connection.driver,
            live_spki,
            connection.peer,
        ))
    }

    async fn attest(
        &self,
        sender: &mut SendRequest<Body>,
        target: NearTarget,
        live_spki: &[u8; 32],
    ) -> Result<()> {
        let nonce = tee_evidence::random_nonce();
        let body = fetch_attestation(sender, report_request(target, &nonce)?).await?;
        let report = evidence::parse_report(&body)?;
        let gateway = &report.gateway_attestation;
        let quote = self
            .quote_fields(&gateway.intel_quote)
            .await
            .context("NEAR gateway quote")?;
        evidence::verify_gateway(gateway, &quote, &nonce, live_spki)?;
        self.refresh_key(target, &report, &nonce).await
    }

    // One verification per target at a time; the others wait and reuse it.
    async fn refresh_key(
        &self,
        target: NearTarget,
        report: &Report,
        nonce: &[u8; 32],
    ) -> Result<()> {
        let mut slot = self.key_slot(target)?.lock().await;
        if slot.is_some_and(|cached| self.usable_key(&cached)) {
            return Ok(());
        }
        *slot = None;
        let mut outcomes = Vec::with_capacity(report.model_attestations.len());
        for replica in &report.model_attestations {
            let outcome = self.verify_replica(target, replica, nonce).await;
            match &outcome {
                Ok(verified) => info!(
                    model = target.model,
                    instance = %verified.instance_id,
                    key = %verified.key.hex(),
                    compose_hash = %verified.compose_hash,
                    latest_deployment = %verified.latest_deployment,
                    "NEAR model replica verified"
                ),
                Err(error) => warn!(
                    model = target.model,
                    instance = %replica.info.instance_id,
                    error = %format!("{error:#}"),
                    "NEAR model replica rejected"
                ),
            }
            outcomes.push((replica.signing_public_key.clone(), outcome));
        }
        let key = evidence::select_key(&outcomes)?;
        if self.is_revoked(&key) {
            bail!(
                "NEAR model key {} was revoked after a receipt mismatch",
                key.hex()
            );
        }
        *slot = Some(CachedKey {
            key,
            verified_at: Instant::now(),
        });
        Ok(())
    }

    async fn verify_replica(
        &self,
        target: NearTarget,
        replica: &ModelAttestation,
        nonce: &[u8; 32],
    ) -> Result<evidence::VerifiedReplica> {
        let quote = self.quote_fields(&replica.intel_quote).await?;
        let manager = self
            .quote_fields(&replica.compose_manager_attestation.quote)
            .await
            .context("compose-manager quote")?;
        let verified = evidence::verify_replica(replica, target.model, nonce, &quote, &manager)?;
        let (request, gpus) = evidence::gpu_request(replica, nonce)?;
        self.appraise_gpus(&request, gpus, nonce)
            .await
            .context("replica GPU evidence")?;
        Ok(verified)
    }

    async fn appraise_gpus(&self, request: &Value, gpus: usize, nonce: &[u8; 32]) -> Result<()> {
        #[cfg(test)]
        if let Some(factory) = &self.test_factory {
            return factory.gpu_verdict(request);
        }

        let jwks = self.nras.jwks().await.context("fetch NVIDIA NRAS keys")?;
        let response = self.nras.attest_v4(request).await?;
        let now = tee_evidence::unix_now()?;
        nras::appraise_v4(&response, &jwks, &hex::encode(nonce), gpus, now)?;
        Ok(())
    }

    async fn quote_fields(&self, quote_hex: &str) -> Result<QuoteFields> {
        let raw = hex::decode(quote_hex).context("decode TDX quote")?;
        #[cfg(test)]
        if let Some(factory) = &self.test_factory {
            return factory.quote_fields(&raw);
        }

        let claims = tee_evidence::verify_quote(&self.collateral, &raw)
            .await
            .context("verify TDX quote against Intel collateral")?;
        Ok(QuoteFields::from_td_report(tee_evidence::td_report(
            &claims.report,
        )?))
    }

    fn key_slot(&self, target: NearTarget) -> Result<&KeySlot> {
        self.keys
            .get(&target)
            .with_context(|| format!("no NEAR key slot for {}", target.model))
    }

    fn usable_key(&self, cached: &CachedKey) -> bool {
        cached.verified_at.elapsed() < MAX_AGE && !self.is_revoked(&cached.key)
    }

    async fn current_key(&self, target: NearTarget) -> Option<ModelKey> {
        let slot = self.key_slot(target).ok()?.lock().await;
        slot.filter(|cached| self.usable_key(cached))
            .map(|cached| cached.key)
    }

    async fn forget_key(&self, target: NearTarget) {
        if let Ok(slot) = self.key_slot(target) {
            *slot.lock().await = None;
        }
    }

    fn is_revoked(&self, key: &ModelKey) -> bool {
        self.revoked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&key.ed25519())
    }

    #[cfg(test)]
    async fn before_inference(&self) {
        if let Some(factory) = &self.test_factory {
            factory.before_inference().await;
        }
    }

    fn spawn_receipt_audit(
        &self,
        id: String,
        expected: receipt::Expected,
        authorization: HeaderValue,
    ) {
        let Ok(permit) = Arc::clone(&self.audits).try_acquire_owned() else {
            warn!(
                model = expected.model,
                "NEAR receipt audit skipped: audits saturated"
            );
            return;
        };
        let verifier = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            verifier.audit_receipt(&id, &expected, &authorization).await;
        });
    }

    // The account owner can withhold a receipt but not forge one: a model-signed
    // receipt that contradicts the request revokes the key for this process.
    async fn audit_receipt(
        &self,
        id: &str,
        expected: &receipt::Expected,
        authorization: &HeaderValue,
    ) {
        for delay in self.receipt_delays {
            tokio::time::sleep(*delay).await;
            let body = match self.fetch_receipt(expected.model, id, authorization).await {
                Ok(Some(body)) => body,
                Ok(None) => continue,
                Err(error) => {
                    warn!(model = expected.model, error = %format!("{error:#}"), "NEAR receipt unavailable");
                    return;
                }
            };
            match receipt::check(&body, expected) {
                Ok(receipt::Outcome::Verified) => {
                    info!(
                        model = expected.model,
                        id, "NEAR receipt matches the sealed request"
                    );
                }
                Ok(receipt::Outcome::NotModelSigned(kind)) => {
                    warn!(
                        model = expected.model,
                        id, kind, "NEAR receipt is not model-signed"
                    );
                }
                Err(mismatch) => {
                    error!(
                        model = expected.model,
                        id,
                        key = %expected.key.hex(),
                        error = %format!("{mismatch:#}"),
                        "NEAR receipt contradicts the sealed request; revoking the model key"
                    );
                    self.revoke(&expected.key).await;
                }
            }
            return;
        }
        warn!(
            model = expected.model,
            id, "NEAR receipt never became available"
        );
    }

    async fn fetch_receipt(
        &self,
        model: &'static str,
        id: &str,
        authorization: &HeaderValue,
    ) -> Result<Option<Bytes>> {
        let target = target_for_model(model).context("receipt for an unknown model")?;
        let pool = self.pool_for(target)?;
        let (mut connection, _key) = self
            .checkout(target, &pool, "fresh NEAR receipt connection")
            .await?;
        let request = receipt_request(model, id, authorization)?;
        connection.requests += 1;
        let response =
            match timeout(ATTESTATION_TIMEOUT, connection.sender.send_request(request)).await {
                Ok(Ok(response)) => response,
                Ok(Err(error)) => {
                    connection.retire();
                    return Err(anyhow::Error::new(error).context("send NEAR receipt request"));
                }
                Err(_) => {
                    connection.retire();
                    bail!("NEAR receipt request timed out");
                }
            };
        let status = response.status();
        let body = Lease::new(Body::new(response.into_body()), connection, pool);
        let body = timeout(
            ATTESTATION_TIMEOUT,
            Limited::new(body, RECEIPT_BODY_LIMIT).collect(),
        )
        .await
        .context("NEAR receipt body timed out")?
        .map_err(|error| anyhow::anyhow!("read NEAR receipt: {error}"))?
        .to_bytes();
        match status {
            StatusCode::OK => Ok(Some(body)),
            StatusCode::NOT_FOUND => Ok(None),
            status => bail!("NEAR receipt lookup answered {status}"),
        }
    }

    async fn revoke(&self, key: &ModelKey) {
        self.revoked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.ed25519());
        for target in TARGETS {
            let Ok(slot) = self.key_slot(target) else {
                continue;
            };
            let mut slot = slot.lock().await;
            if slot.is_some_and(|cached| cached.key == *key) {
                *slot = None;
            }
        }
    }
}

/// Admit a request for exactly one target and read its body. Runs before any
/// connection is used or opened.
async fn prepare(request: Request<Body>) -> Result<Prepared, NearError> {
    let bad = |message: String| NearError::BadRequest(message);
    let mut selectors = request.headers().get_all(SELECTOR_HEADER).iter();
    let (Some(selector), None) = (selectors.next(), selectors.next()) else {
        return Err(bad(format!(
            "NEAR requests need exactly one {SELECTOR_HEADER}"
        )));
    };
    let selector = selector
        .to_str()
        .map_err(|_| bad(format!("{SELECTOR_HEADER} is not ASCII")))?;
    let target = target_for_model(selector)
        .ok_or_else(|| bad(format!("{selector} is not a verified NEAR model")))?;
    if request.method() != Method::POST || request.uri().path() != target.path {
        return Err(bad(format!(
            "{} is served only at POST {}, not {} {}",
            target.model,
            target.path,
            request.method(),
            request.uri().path()
        )));
    }
    let authorization = request
        .headers()
        .get(AUTHORIZATION)
        .filter(|value| {
            value
                .to_str()
                .ok()
                .and_then(|value| value.strip_prefix("Bearer "))
                .is_some_and(|key| !key.is_empty())
        })
        .cloned()
        .ok_or(NearError::MissingCredential)?;
    let body = to_bytes(request.into_body(), e2ee::MAX_INNER_BYTES)
        .await
        .map_err(|error| bad(format!("read NEAR request body: {error}")))?;
    let Ok(Value::Object(fields)) = serde_json::from_slice::<Value>(&body) else {
        return Err(bad("request body is not a JSON object".to_owned()));
    };
    if fields.get("model").and_then(Value::as_str) != Some(target.model) {
        return Err(bad(format!(
            "body model must equal the selector {}",
            target.model
        )));
    }
    let stream = match fields.get("stream") {
        None | Some(Value::Null | Value::Bool(false)) => false,
        Some(Value::Bool(true)) if target.chat() => true,
        Some(Value::Bool(true)) => return Err(bad(format!("{} does not stream", target.model))),
        Some(_) => return Err(bad("stream must be a boolean".to_owned())),
    };
    Ok(Prepared {
        target,
        authorization,
        body,
        stream,
    })
}

/// Seal the exact buyer bytes to `key` and build the only request shape that
/// is ever sent to the gateway for inference.
fn sealed_request(
    prepared: &Prepared,
    key: &ModelKey,
) -> Result<(SealedRequest, Request<Body>), NearError> {
    let target = prepared.target;
    let envelope = Envelope {
        path: target.path,
        model: target.model,
        stream: target.chat().then_some(prepared.stream),
    };
    let now = tee_evidence::unix_now().map_err(NearError::Attestation)?;
    let sealed = e2ee::seal(&prepared.body, key, envelope, now)
        .map_err(|error| NearError::BadRequest(format!("{error:#}")))?;
    let request = Request::builder()
        .method(Method::POST)
        .uri(target.path)
        .header(HOST, GATEWAY_HOST)
        .header(AUTHORIZATION, prepared.authorization.clone())
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT_ENCODING, "identity")
        .header("x-signing-algo", "ed25519")
        .header("x-client-pub-key", &sealed.reply_key_hex)
        .header("x-encryption-version", "4")
        .header("x-model-pub-key", key.hex())
        .header("x-no-aliasing", "true")
        .body(Body::from(sealed.body.clone()))
        .map_err(|error| {
            NearError::Transport(anyhow::Error::new(error).context("build NEAR request"))
        })?;
    Ok((sealed, request))
}

fn report_request(target: NearTarget, nonce: &[u8; 32]) -> Result<Request<Body>> {
    let uri: Uri = format!(
        "/v1/attestation/report?model={}&provider=near&signing_algo=ed25519\
         &include_tls_fingerprint=true&nonce={}",
        target.model,
        hex::encode(nonce)
    )
    .parse()
    .context("build NEAR attestation URI")?;
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(HOST, GATEWAY_HOST)
        .header("x-no-aliasing", "true")
        .body(Body::empty())
        .context("build NEAR attestation request")
}

fn receipt_request(model: &str, id: &str, authorization: &HeaderValue) -> Result<Request<Body>> {
    anyhow::ensure!(
        !id.is_empty()
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
        "completion id is not URL-safe"
    );
    let uri: Uri = format!("/v1/signature/{id}?model={model}&signing_algo=ed25519")
        .parse()
        .context("build NEAR receipt URI")?;
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(HOST, GATEWAY_HOST)
        .header(AUTHORIZATION, authorization.clone())
        .body(Body::empty())
        .context("build NEAR receipt request")
}

fn json_response(json: Vec<u8>) -> Response<Body> {
    let mut response = Response::new(Body::from(json));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

async fn wait_for_readiness(sender: &mut SendRequest<Body>) -> Result<()> {
    timeout(READY_TIMEOUT, sender.ready())
        .await
        .context("NEAR connection readiness timed out")?
        .context("NEAR connection closed before inference")
}

async fn finish_preflight(mut connection: Attested) -> Result<()> {
    // Drop the sender to request graceful shutdown, but keep the driver owned
    // by Attested so a timeout or cancellation still aborts the transport.
    let (placeholder_io, placeholder_peer) = tokio::io::duplex(1);
    let (placeholder_sender, placeholder_driver) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(placeholder_io))
            .await
            .context("prepare NEAR preflight connection shutdown")?;
    drop(placeholder_driver);
    drop(placeholder_peer);
    drop(std::mem::replace(
        &mut connection.sender,
        placeholder_sender,
    ));
    match timeout(Duration::from_secs(2), &mut connection.driver).await {
        Ok(joined) => joined
            .context("join NEAR HTTP connection")?
            .context("NEAR HTTP connection"),
        Err(_) => Ok(()),
    }
}

async fn fetch_attestation(
    sender: &mut SendRequest<Body>,
    request: Request<Body>,
) -> Result<Bytes> {
    // One deadline covers the complete HTTP response. Receiving headers or
    // another body chunk must not reset the attestation budget.
    timeout(ATTESTATION_TIMEOUT, async {
        let response = sender
            .send_request(request)
            .await
            .context("send NEAR attestation request")?;
        if response.status() != StatusCode::OK {
            bail!("NEAR attestation endpoint returned {}", response.status());
        }
        Ok(Limited::new(response.into_body(), ATTESTATION_LIMIT)
            .collect()
            .await
            .map_err(|error| anyhow::anyhow!("read NEAR attestation response: {error}"))?
            .to_bytes())
    })
    .await
    .context("NEAR attestation request timed out")?
}

enum InferenceSendError {
    /// Hyper returned the request before serializing it onto the connection.
    Unsent(anyhow::Error),
    Failed(anyhow::Error),
}

async fn send_inference(
    sender: &mut SendRequest<Body>,
    request: Request<Body>,
) -> std::result::Result<Response<hyper::body::Incoming>, InferenceSendError> {
    match timeout(INFERENCE_TIMEOUT, sender.try_send_request(request)).await {
        Err(_) => Err(InferenceSendError::Failed(anyhow::anyhow!(
            "NEAR inference timed out"
        ))),
        Ok(Ok(response)) => Ok(response),
        Ok(Err(mut error)) => {
            let unsent = error.take_message().is_some();
            let source = anyhow::Error::new(error.into_error())
                .context("send NEAR inference on attested TLS connection");
            if unsent {
                Err(InferenceSendError::Unsent(source))
            } else {
                Err(InferenceSendError::Failed(source))
            }
        }
    }
}

#[cfg(test)]
mod tests;
