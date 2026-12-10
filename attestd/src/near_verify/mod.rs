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

mod deployment;
mod e2ee;
mod error;
mod evidence;
mod receipt;
mod request;
mod response;

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use axum::body::{Body, Bytes};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, Request, Response, StatusCode};
use chrono::DateTime;
use dcap_qvl::collateral::CollateralClient;
use futures_util::{StreamExt as _, TryStreamExt as _};
use http_body_util::{BodyExt as _, Limited};
use hyper::client::conn::http1::SendRequest;
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout, Instant};
use tokio_rustls::TlsConnector;
use tracing::{error, info, warn};

use crate::attested_pool::{Attested, Lease, Pool, MAX_AGE};
use crate::tee_evidence::{self, nras};
use crate::upstream_proxy::{self, retry_attestation, UpstreamConnection, INFERENCE_TIMEOUT};

pub use error::NearError;

use e2ee::{ModelKey, ResponseOpener};
use evidence::{ModelAttestation, QuoteFields, Report, VerifiedReplica};
use request::Prepared;
use response::StreamDecryptor;

pub const SELECTOR_HEADER: &str = "x-gm-upstream-model";
pub const GATEWAY_HOST: &str = "cloud-api.near.ai";
const PROVIDER: &str = "NEAR";
const ATTESTATION_LIMIT: usize = 16 * 1024 * 1024;
const ATTESTATION_TIMEOUT: Duration = Duration::from_secs(120);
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
// Bodies at least this large are parsed or sealed off the async workers.
const OFFLOAD_BYTES: usize = 64 * 1024;
const MAX_RETRY_AFTER_SECS: u32 = 300;
// Room for two maximum image responses with their decrypted copies, or many
// sealed requests, within a 4 GB CVM shared with the other miner services.
const BUDGET_MIB: usize = 512;
const MIB: usize = 1024 * 1024;
const REFRESH_BACKOFF: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct NearTarget {
    pub model: &'static str,
    pub path: &'static str,
    /// This target's index in [`TARGETS`]; private so every value is one of them.
    slot: usize,
}

pub const TARGETS: [NearTarget; 3] = [
    NearTarget {
        model: "Qwen/Qwen3.8-27B",
        path: CHAT_COMPLETIONS,
        slot: 0,
    },
    NearTarget {
        model: "z-ai/glm-5.3-flash",
        path: CHAT_COMPLETIONS,
        slot: 1,
    },
    NearTarget {
        model: "black-forest-labs/FLUX.2-klein-4B",
        path: IMAGES_GENERATIONS,
        slot: 2,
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

/// Keys a model-signed receipt contradicted, kept for the process lifetime.
type RevokedKeys = Arc<Mutex<HashSet<[u8; 32]>>>;

#[derive(Clone, Copy)]
struct CachedKey {
    key: ModelKey,
    /// Ten minutes after verification, or the evidence's earliest expiry.
    usable_until: Instant,
    /// The Unix second the earliest Intel collateral or NVIDIA verdict expires.
    evidence_expires_at: u64,
    /// The target's key generation when this key was cached.
    generation: u64,
}

/// One target's attested connections and its verified model key.
#[derive(Default)]
struct TargetState {
    pool: Arc<Pool>,
    key: tokio::sync::Mutex<Option<CachedKey>>,
    /// Bumped whenever the cached key is invalidated, so copies of it already
    /// checked out are not dispatched.
    generation: AtomicU64,
    /// The last failed replica verification, shared with requests that were
    /// waiting on it until the backoff passes.
    failed: Mutex<Option<(Instant, String)>>,
    /// How many replicas the latest verification listed and passed.
    tally: Mutex<ReplicaTally>,
}

/// The replicas one key verification listed, and how many passed every check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplicaTally {
    pub listed: usize,
    pub verified: usize,
}

#[derive(Clone)]
pub struct NearVerifier {
    tls: TlsConnector,
    collateral: CollateralClient,
    nras: nras::NrasClient,
    targets: Arc<[TargetState; TARGETS.len()]>,
    revoked: RevokedKeys,
    deployments: &'static deployment::Allowlist,
    model_keys: &'static evidence::ModelKeys,
    audits: Arc<Semaphore>,
    /// MiB of buffered request bodies, sealing buffers and complete responses
    /// with their decryption, process-wide.
    budget: Arc<Semaphore>,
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

/// An inference request that reached the gateway, with what checks its answer.
struct Sent {
    connection: Attested,
    response: Response<hyper::body::Incoming>,
    opener: ResponseOpener,
    key: ModelKey,
    audit: Option<receipt::Pending>,
}

/// What a stream's body carries between upstream chunks.
struct StreamState {
    upstream: http_body_util::BodyDataStream<hyper::body::Incoming>,
    /// Returned to the pool once the stream's end authenticates.
    held: Option<(Attested, Arc<Pool>)>,
    decryptor: StreamDecryptor,
    verifier: NearVerifier,
    /// Taken when the audit is scheduled, so it runs once.
    audit: Option<receipt::Pending>,
    response: ResponseDigest,
    authorization: HeaderValue,
}

/// Every upstream byte of a stream, which the model's receipt hashes as its
/// response. The audit starts at the authenticated end frame, before the rest
/// arrives; the digest goes to it once the stream ends or is dropped.
#[derive(Default)]
struct ResponseDigest {
    hasher: Sha256,
    audit: Option<oneshot::Sender<[u8; 32]>>,
}

impl Drop for ResponseDigest {
    fn drop(&mut self) {
        if let Some(audit) = self.audit.take() {
            let _ = audit.send(self.hasher.clone().finalize().into());
        }
    }
}

impl NearVerifier {
    /// Build the TLS, Intel collateral, and NVIDIA verification clients.
    ///
    /// # Errors
    ///
    /// Returns an error when a verification client cannot be configured.
    pub fn new() -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_roots(roots)
    }

    // The bearer token goes only to a peer that holds a WebPKI certificate
    // for the gateway host; the TDX report then pins that certificate's key.
    fn with_roots(roots: RootCertStore) -> Result<Self> {
        let tls_config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls: TlsConnector::from(Arc::new(tls_config)),
            collateral: tee_evidence::collateral_client()?,
            nras: nras::NrasClient::new()?,
            targets: Arc::default(),
            revoked: Arc::default(),
            deployments: deployment::compiled()?,
            model_keys: &evidence::MODEL_KEYS,
            audits: Arc::new(Semaphore::new(MAX_RECEIPT_AUDITS)),
            budget: Arc::new(Semaphore::new(BUDGET_MIB)),
            receipt_delays: &RECEIPT_DELAYS,
            #[cfg(test)]
            test_factory: None,
        })
    }

    /// Verify the gateway and every model replica for `target` without
    /// sending inference. `ip` pins the TCP peer; TLS SNI, HTTP Host and every
    /// attestation binding still use the compiled gateway identity.
    ///
    /// Succeeds when the pinned key qualifies: every listed replica presenting it
    /// passed. The tally shows whether replicas presenting other keys failed.
    ///
    /// # Errors
    ///
    /// Returns an error for any connection or attestation failure.
    pub async fn preflight(&self, target: NearTarget, ip: Option<IpAddr>) -> Result<ReplicaTally> {
        *self.state(target).key.lock().await = None;
        self.state(target).generation.fetch_add(1, Ordering::SeqCst);
        *lock(&self.state(target).failed) = None;
        let (connection, _key) = self.connect_and_attest(target, ip, true).await?;
        connection.close(PROVIDER).await?;
        Ok(*lock(&self.state(target).tally))
    }

    /// Serve one request; every failure becomes a response naming its cause.
    pub async fn forward(&self, request: Request<Body>) -> Response<Body> {
        self.try_forward(request)
            .await
            .unwrap_or_else(NearError::into_response)
    }

    #[must_use]
    pub fn idle_connections(&self, target: NearTarget) -> usize {
        self.state(target).pool.idle()
    }

    fn state(&self, target: NearTarget) -> &TargetState {
        &self.targets[target.slot]
    }

    async fn try_forward(&self, request: Request<Body>) -> Result<Response<Body>, NearError> {
        let prepared = request::prepare(request, &self.budget).await?;
        let target = prepared.target;
        // Work the budget cannot take is refused before it reaches NEAR.
        let response_budget = if prepared.stream {
            None
        } else {
            Some(reserve(&self.budget, None, 0)?)
        };
        self.known_failure(target).map_err(NearError::Attestation)?;
        let (connection, key) = self
            .checkout(target, "fresh NEAR connection")
            .await
            .map_err(NearError::Attestation)?;
        let sent = self.send(&prepared, connection, key).await?;
        drop((prepared.body, prepared.reservation));
        let status = sent.response.status();
        let retry_after = upstream_proxy::retry_after_secs(sent.response.headers())
            .map(|seconds| seconds.min(MAX_RETRY_AFTER_SECS));
        if let Some(served_by) = sent.response.headers().get("x-serving-provider") {
            if served_by != "near" {
                warn!(model = target.model, served_by = ?served_by, "NEAR gateway reports another provider");
            }
        }
        let pool = Arc::clone(&self.state(target).pool);
        if status != StatusCode::OK {
            let body = Lease::new(Body::new(sent.response.into_body()), sent.connection, pool);
            return Err(self
                .upstream_error(target, sent.key, (status, retry_after), body)
                .await);
        }
        // The connection returns to the pool only after its answer
        // authenticates; any failure before then drops and so retires it.
        if prepared.stream {
            let state = StreamState {
                upstream: sent.response.into_body().into_data_stream(),
                held: Some((sent.connection, pool)),
                decryptor: StreamDecryptor::new(sent.opener, target.model),
                verifier: self.clone(),
                audit: sent.audit,
                response: ResponseDigest::default(),
                authorization: prepared.authorization,
            };
            return open_stream(state).await;
        }
        let (bytes, budget) = self
            .buffer_response(sent.response.into_body(), response_budget)
            .await?;
        let connection = sent.connection;
        let opener = sent.opener;
        let audited = sent.audit.is_some();
        let (json, id, response_hash) = blocking(move || {
            let (json, id) = response::open_complete(opener, &bytes, target.model, target.chat())?;
            let response_hash = audited.then(|| <[u8; 32]>::from(Sha256::digest(&bytes)));
            Ok((json, id, response_hash))
        })
        .await
        .map_err(NearError::BadResponse)?;
        pool.give_back(connection);
        if let (Some(id), Some(pending), Some(response_hash)) = (id, sent.audit, response_hash) {
            let (answered, response) = oneshot::channel();
            let _ = answered.send(response_hash);
            self.spawn_receipt_audit(id, (pending, response), prepared.authorization);
        }
        Ok(json_response(json, budget))
    }

    /// Read a complete response, reserving its bytes and roughly half again
    /// for the decrypted copy from the shared budget as they arrive.
    async fn buffer_response(
        &self,
        mut body: hyper::body::Incoming,
        mut permit: Option<OwnedSemaphorePermit>,
    ) -> Result<(Bytes, OwnedSemaphorePermit), NearError> {
        let mut buffered = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|error| {
                NearError::Transport(anyhow::anyhow!("read NEAR response: {error}"))
            })?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if buffered.len() + data.len() > MAX_RESPONSE_BYTES {
                return Err(NearError::Transport(anyhow::anyhow!(
                    "NEAR response exceeds {MAX_RESPONSE_BYTES} bytes"
                )));
            }
            let len = buffered.len() + data.len();
            permit = Some(reserve(&self.budget, permit, len + len / 2)?);
            buffered.extend_from_slice(&data);
        }
        Ok((Bytes::from(buffered), reserve(&self.budget, permit, 0)?))
    }

    // Only a request that never reached the wire is sent again, on a freshly
    // attested connection, sealed anew to the key verified there.
    async fn send(
        &self,
        prepared: &Prepared,
        connection: Attested,
        key: CachedKey,
    ) -> Result<Sent, NearError> {
        let source = match self.attempt(prepared, connection, key).await? {
            Ok(sent) => return Ok(sent),
            Err(InferenceSendError::Unsent(source)) => source,
            Err(InferenceSendError::Failed(error)) => return Err(NearError::Transport(error)),
        };
        let (retry, key) = self
            .fresh_connection(prepared.target, "fresh NEAR retry connection")
            .await
            .map_err(|error| {
                NearError::Attestation(error.context(format!(
                    "freshly attest NEAR connection after unsent request: {source:#}"
                )))
            })?;
        match self.attempt(prepared, retry, key).await? {
            Ok(sent) => Ok(sent),
            Err(InferenceSendError::Unsent(error) | InferenceSendError::Failed(error)) => {
                Err(NearError::Transport(error.context(format!(
                    "fresh NEAR inference retry after unsent request: {source:#}"
                ))))
            }
        }
    }

    /// Seal and send once. The outer error is a failure to seal; the inner
    /// one a send failure, after which the connection is retired.
    async fn attempt(
        &self,
        prepared: &Prepared,
        mut connection: Attested,
        cached: CachedKey,
    ) -> Result<Result<Sent, InferenceSendError>, NearError> {
        let key = cached.key;
        let sealed = request::sealed_request(prepared, key).await?;
        #[cfg(test)]
        self.before_inference().await;
        // Key refresh and sealing can outlast the connection or the key.
        if !self.state(prepared.target).pool.usable(&connection)
            || !self.usable_key(prepared.target, &cached)
        {
            connection.retire();
            return Ok(Err(InferenceSendError::Unsent(anyhow::anyhow!(
                "NEAR connection or model key expired, or the key was revoked, before dispatch"
            ))));
        }
        connection.requests += 1;
        match send_inference(&mut connection.sender, sealed.request).await {
            Ok(response) => Ok(Ok(Sent {
                connection,
                response,
                opener: sealed.opener,
                key,
                audit: sealed.request_hash.map(|request_hash| receipt::Pending {
                    target: prepared.target,
                    key,
                    request_hash,
                }),
            })),
            Err(error) => {
                connection.retire();
                Ok(Err(error))
            }
        }
    }

    async fn upstream_error(
        &self,
        target: NearTarget,
        key: ModelKey,
        (status, retry_after): (StatusCode, Option<u32>),
        body: Lease,
    ) -> NearError {
        // NEAR answers 421 when no replica holds the pinned persistent key.
        if status == StatusCode::MISDIRECTED_REQUEST {
            warn!(
                model = target.model,
                "NEAR no longer serves the pinned model key; re-attesting"
            );
            self.forget_key(target, key).await;
        }
        // Read the body so the connection can return to the pool.
        let read = timeout(
            ERROR_BODY_WAIT,
            Limited::new(body, ERROR_BODY_LIMIT).collect(),
        )
        .await;
        if status == StatusCode::MISDIRECTED_REQUEST {
            return NearError::StaleModelKey;
        }
        if let Ok(Ok(collected)) = read {
            if let Some(refusal) = error::read_refusal(status, &collected.to_bytes()) {
                return refusal;
            }
        }
        NearError::Upstream {
            status,
            retry_after,
        }
    }

    /// A ready pooled connection with a current key, refreshing the key over
    /// that connection when it has expired, else a freshly attested one.
    async fn checkout(&self, target: NearTarget, fresh: &str) -> Result<(Attested, CachedKey)> {
        let pool = &self.state(target).pool;
        let current = self.current_key(target).await;
        while let Some(mut connection) = pool.take() {
            if wait_for_readiness(&mut connection.sender).await.is_err()
                || !pool.usable(&connection)
            {
                connection.retire();
                continue;
            }
            let refreshed = match current {
                Some(key) => Ok(key),
                None => self.refresh_key(target, &mut connection.sender).await,
            };
            match refreshed {
                Ok(key) => return Ok((connection, key)),
                Err(error) => {
                    warn!(model = target.model, error = %format!("{error:#}"), "NEAR key refresh on a pooled connection failed");
                    connection.retire();
                    break;
                }
            }
        }
        self.fresh_connection(target, fresh).await
    }

    /// A ready pooled connection whose gateway is attested, for requests that
    /// need no model key.
    async fn checkout_gateway(&self, target: NearTarget) -> Result<Attested> {
        let pool = &self.state(target).pool;
        while let Some(mut connection) = pool.take() {
            if wait_for_readiness(&mut connection.sender).await.is_ok() && pool.usable(&connection)
            {
                return Ok(connection);
            }
            connection.retire();
        }
        let (mut connection, _key) = self.connect_and_attest(target, None, false).await?;
        if let Err(error) = wait_for_readiness(&mut connection.sender).await {
            connection.retire();
            return Err(error.context("fresh NEAR receipt connection is not ready"));
        }
        if !pool.usable(&connection) {
            connection.retire();
            bail!("fresh NEAR receipt connection expired or closed before use");
        }
        Ok(connection)
    }

    async fn fresh_connection(
        &self,
        target: NearTarget,
        what: &str,
    ) -> Result<(Attested, CachedKey)> {
        let (mut connection, key) = self.connect_and_attest(target, None, true).await?;
        if let Err(error) = wait_for_readiness(&mut connection.sender).await {
            connection.retire();
            return Err(error.context(format!("{what} is not ready")));
        }
        if !self.state(target).pool.usable(&connection) {
            connection.retire();
            bail!("{what} expired or closed before inference");
        }
        let Some(key) = key else {
            connection.retire();
            bail!("NEAR model key was not verified");
        };
        Ok((connection, key))
    }

    async fn connect_and_attest(
        &self,
        target: NearTarget,
        ip: Option<IpAddr>,
        want_key: bool,
    ) -> Result<(Attested, Option<CachedKey>)> {
        let mut attempt = 0;
        retry_attestation(PROVIDER, || {
            let current_attempt = attempt;
            attempt += 1;
            self.connect_and_attest_once(target, ip, current_attempt, want_key)
        })
        .await
    }

    async fn connect_and_attest_once(
        &self,
        target: NearTarget,
        ip: Option<IpAddr>,
        attempt: usize,
        want_key: bool,
    ) -> Result<(Attested, Option<CachedKey>)> {
        if want_key {
            self.known_failure(target)?;
        }
        let upstream = self.connect(ip, attempt).await?;
        let live_spki = tee_evidence::spki_sha256(upstream.leaf.as_ref())
            .context("hash NEAR gateway TLS certificate key")?;
        let peer = upstream.peer;
        let mut connection = Attested {
            sender: upstream.sender,
            driver: upstream.driver,
            attested_at: Instant::now(),
            idle_since: None,
            expires_at: None,
            requests: 0,
        };
        let (gateway_expiry, key) = self
            .attest(&mut connection.sender, target, live_spki, want_key)
            .await
            .with_context(|| format!("attest {GATEWAY_HOST} for {} via {peer}", target.model))?;
        connection.expires_at = Some(
            i64::try_from(gateway_expiry)
                .ok()
                .and_then(|seconds| DateTime::from_timestamp(seconds, 0))
                .with_context(|| format!("NEAR gateway collateral expiry {gateway_expiry}"))?,
        );
        #[cfg(test)]
        if let Some(factory) = &self.test_factory {
            factory.after_attestation().await;
        }
        Ok((connection, key))
    }

    async fn connect(&self, ip: Option<IpAddr>, attempt: usize) -> Result<UpstreamConnection> {
        #[cfg(test)]
        if let Some(factory) = &self.test_factory {
            return factory.connect(&self.tls, ip).await;
        }

        upstream_proxy::connect(
            &self.tls,
            PROVIDER,
            GATEWAY_HOST,
            ip.map(|ip| SocketAddr::new(ip, 443)),
            attempt,
        )
        .await
    }

    /// Verify the gateway on this connection, and the model key if wanted.
    /// Returns the Unix second the gateway's collateral expires.
    async fn attest(
        &self,
        sender: &mut SendRequest<Body>,
        target: NearTarget,
        live_spki: [u8; 32],
        want_key: bool,
    ) -> Result<(u64, Option<CachedKey>)> {
        // Replica evidence costs NEAR a fresh GPU collection: only the
        // connection that takes an empty key slot asks for it with its own
        // gateway report; the others wait for that verdict.
        let owner = if want_key {
            self.state(target).key.try_lock().ok().filter(|slot| {
                slot.as_ref()
                    .is_none_or(|cached| !self.usable_key(target, cached))
                    && self.recent_failure(target).is_none()
            })
        } else {
            None
        };
        let nonce = tee_evidence::random_nonce();
        let report = fetch_report(sender, owner.is_some().then_some(target), &nonce).await?;
        let (quote, gateway_expiry) = self
            .quote_fields(&report.gateway_attestation.intel_quote)
            .await
            .context("NEAR gateway quote")?;
        let report = blocking(move || {
            evidence::verify_gateway(&report.gateway_attestation, &quote, &nonce, &live_spki)?;
            Ok(report)
        })
        .await?;
        let key = match owner {
            Some(mut slot) => Some(self.store_key(&mut slot, target, &report, &nonce).await?),
            None if want_key => Some(self.refresh_key(target, sender).await?),
            None => None,
        };
        Ok((gateway_expiry, key))
    }

    // One verification per target at a time; the others wait and reuse it.
    async fn refresh_key(
        &self,
        target: NearTarget,
        sender: &mut SendRequest<Body>,
    ) -> Result<CachedKey> {
        let mut slot = self.state(target).key.lock().await;
        if let Some(cached) = slot.filter(|cached| self.usable_key(target, cached)) {
            return Ok(cached);
        }
        self.known_failure(target)?;
        // The connection's gateway is already attested; only the replicas
        // must be bound to this fresh nonce.
        let nonce = tee_evidence::random_nonce();
        let report = fetch_report(sender, Some(target), &nonce).await?;
        self.store_key(&mut slot, target, &report, &nonce).await
    }

    async fn store_key(
        &self,
        slot: &mut Option<CachedKey>,
        target: NearTarget,
        report: &Report,
        nonce: &[u8; 32],
    ) -> Result<CachedKey> {
        *slot = None;
        let verified = self.verify_replicas(target, report, nonce).await;
        *lock(&self.state(target).failed) = verified
            .as_ref()
            .err()
            .map(|error| (Instant::now(), format!("{error:#}")));
        let (key, expires_at) = verified?;
        let evidence_left =
            Duration::from_secs(expires_at.saturating_sub(tee_evidence::unix_now()?));
        let cached = CachedKey {
            key,
            usable_until: Instant::now() + evidence_left.min(MAX_AGE),
            evidence_expires_at: expires_at,
            generation: self.state(target).generation.load(Ordering::SeqCst),
        };
        *slot = Some(cached);
        Ok(cached)
    }

    async fn verify_replicas(
        &self,
        target: NearTarget,
        report: &Report,
        nonce: &[u8; 32],
    ) -> Result<(ModelKey, u64)> {
        let raw = report.model_attestations.clone();
        let replicas = blocking(move || evidence::replicas(raw.as_deref())).await?;
        let jwks = self.nras_keys().await?;
        let outcomes =
            futures_util::future::join_all(replicas.into_iter().map(|(presented, replica)| {
                let jwks = jwks.as_ref();
                async move {
                    let (instance, outcome) = match replica {
                        Ok(replica) => {
                            let instance = replica.info.instance_id.clone();
                            (
                                instance,
                                self.verify_replica(target, replica, nonce, jwks).await,
                            )
                        }
                        Err(error) => (String::new(), Err(error)),
                    };
                    log_replica(target, &instance, &outcome);
                    (presented, outcome)
                }
            }))
            .await;
        *lock(&self.state(target).tally) = ReplicaTally {
            listed: outcomes.len(),
            verified: outcomes
                .iter()
                .filter(|(_, outcome)| outcome.is_ok())
                .count(),
        };
        let pinned = evidence::pinned_key(self.model_keys, target.model)?;
        let (key, expires_at) = evidence::select_key(&outcomes, pinned)?;
        ensure!(
            !self.is_revoked(&key),
            "NEAR model key {pinned} was revoked"
        );
        Ok((key, expires_at))
    }

    /// A replica verification that failed within the backoff fails again
    /// without connecting.
    fn known_failure(&self, target: NearTarget) -> Result<()> {
        match self.recent_failure(target) {
            Some(why) => {
                bail!(
                    "NEAR model key verification failed within the last {REFRESH_BACKOFF:?}: {why}"
                )
            }
            None => Ok(()),
        }
    }

    fn recent_failure(&self, target: NearTarget) -> Option<String> {
        lock(&self.state(target).failed)
            .as_ref()
            .filter(|(at, _)| at.elapsed() < REFRESH_BACKOFF)
            .map(|(_, why)| why.clone())
    }

    async fn verify_replica(
        &self,
        target: NearTarget,
        replica: ModelAttestation,
        nonce: &[u8; 32],
        jwks: Option<&nras::Jwks>,
    ) -> Result<VerifiedReplica> {
        let ((quote, quote_expiry), (manager, manager_expiry)) =
            tokio::try_join!(self.quote_fields(&replica.intel_quote), async {
                self.quote_fields(&replica.compose_manager_attestation.quote)
                    .await
                    .context("compose-manager quote")
            },)?;
        let nonce = *nonce;
        let (deployments, keys) = (self.deployments, self.model_keys);
        let (mut verified, request, gpus) = blocking(move || {
            let verified = evidence::verify_replica(
                &replica,
                (target.model, deployments, keys),
                &nonce,
                &quote,
                &manager,
            )?;
            let (request, gpus) = evidence::gpu_request(&replica, &nonce)?;
            Ok((verified, request, gpus))
        })
        .await?;
        let gpu_expiry = self
            .appraise_gpus(&request, gpus, &nonce, jwks)
            .await
            .context("replica GPU evidence")?;
        verified.expires_at = quote_expiry.min(manager_expiry).min(gpu_expiry);
        Ok(verified)
    }

    async fn nras_keys(&self) -> Result<Option<nras::Jwks>> {
        #[cfg(test)]
        if self.test_factory.is_some() {
            return Ok(None);
        }

        self.nras
            .jwks()
            .await
            .map(Some)
            .context("fetch NVIDIA NRAS keys")
    }

    async fn appraise_gpus(
        &self,
        request: &Value,
        gpus: usize,
        nonce: &[u8; 32],
        jwks: Option<&nras::Jwks>,
    ) -> Result<u64> {
        #[cfg(test)]
        if let Some(factory) = &self.test_factory {
            return factory.gpu_verdict(request);
        }

        let jwks = jwks.context("NVIDIA NRAS keys were not fetched")?;
        self.nras
            .appraise(request, jwks, &hex::encode(nonce), gpus)
            .await
    }

    /// The quote's appraised fields and the Unix second its collateral expires.
    async fn quote_fields(&self, quote_hex: &str) -> Result<(QuoteFields, u64)> {
        let raw = hex::decode(quote_hex).context("decode TDX quote")?;
        #[cfg(test)]
        if let Some(factory) = &self.test_factory {
            return factory.quote_fields(&raw);
        }

        let collateral = tee_evidence::fetch_collateral(&self.collateral, &raw).await?;
        blocking(move || {
            let now = tee_evidence::unix_now()?;
            let claims = tee_evidence::verify_signature_chain(&raw, collateral, now)?;
            let report = tee_evidence::appraise(&claims, now)
                .context("verify TDX quote against Intel collateral")?;
            Ok((
                QuoteFields::from_td_report(report),
                claims.earliest_expiration_date,
            ))
        })
        .await
    }

    // The wall clock checks the evidence itself; the monotonic clock bounds
    // the key's age even if the wall clock steps back.
    fn usable_key(&self, target: NearTarget, cached: &CachedKey) -> bool {
        cached.generation == self.state(target).generation.load(Ordering::SeqCst)
            && Instant::now() < cached.usable_until
            && tee_evidence::unix_now().is_ok_and(|now| now < cached.evidence_expires_at)
            && !self.is_revoked(&cached.key)
    }

    async fn current_key(&self, target: NearTarget) -> Option<CachedKey> {
        let slot = self.state(target).key.lock().await;
        slot.filter(|cached| self.usable_key(target, cached))
    }

    async fn forget_key(&self, target: NearTarget, key: ModelKey) {
        let mut slot = self.state(target).key.lock().await;
        if slot.is_some_and(|cached| cached.key == key) {
            *slot = None;
            self.state(target).generation.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn is_revoked(&self, key: &ModelKey) -> bool {
        self.revoked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&key.ed25519())
    }

    fn revoke(&self, key: &ModelKey) {
        self.revoked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.ed25519());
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
        (pending, response): (receipt::Pending, oneshot::Receiver<[u8; 32]>),
        authorization: HeaderValue,
    ) {
        let model = pending.target.model;
        let Ok(permit) = Arc::clone(&self.audits).try_acquire_owned() else {
            warn!(model, "NEAR receipt audit skipped: audits saturated");
            return;
        };
        let verifier = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(response_hash)) = timeout(ATTESTATION_TIMEOUT, response).await else {
                warn!(
                    model,
                    id, "NEAR receipt audit skipped: the response never finished"
                );
                return;
            };
            let expected = pending.answered(response_hash);
            verifier.audit_receipt(&id, &expected, &authorization).await;
        });
    }

    // The account owner can withhold or garble a receipt but not forge one:
    // only a receipt the attested key signed can revoke that key.
    async fn audit_receipt(
        &self,
        id: &str,
        expected: &receipt::Expected,
        authorization: &HeaderValue,
    ) {
        let model = expected.target.model;
        for delay in self.receipt_delays {
            tokio::time::sleep(*delay).await;
            let body = match self.fetch_receipt(expected.target, id, authorization).await {
                Ok(Some(body)) => body,
                Ok(None) => continue,
                Err(error) => {
                    warn!(model, error = %format!("{error:#}"), "NEAR receipt unavailable");
                    return;
                }
            };
            match receipt::check(&body, expected) {
                Ok(receipt::Outcome::Verified) => {
                    info!(model, id, "NEAR receipt matches the sealed request");
                }
                Ok(receipt::Outcome::NotModelSigned(kind)) => {
                    warn!(model, id, kind, "NEAR receipt is not model-signed");
                }
                Ok(receipt::Outcome::Contradicted(why)) => {
                    error!(
                        model,
                        id,
                        key = %expected.key.hex(),
                        error = why,
                        "NEAR receipt contradicts the sealed request; revoking the model key"
                    );
                    self.revoke(&expected.key);
                }
                Err(error) => {
                    warn!(model, id, error = %format!("{error:#}"), "NEAR receipt is unverified");
                }
            }
            return;
        }
        warn!(model, id, "NEAR receipt never became available");
    }

    async fn fetch_receipt(
        &self,
        target: NearTarget,
        id: &str,
        authorization: &HeaderValue,
    ) -> Result<Option<Bytes>> {
        let mut connection = self.checkout_gateway(target).await?;
        let request = request::receipt_request(target, id, authorization)?;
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
        let pool = Arc::clone(&self.state(target).pool);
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
}

fn log_replica(target: NearTarget, instance: &str, outcome: &Result<VerifiedReplica>) {
    match outcome {
        Ok(verified) => info!(
            model = target.model,
            instance = %verified.instance_id,
            key = %verified.key.hex(),
            compose_hash = %verified.compose_hash,
            deployed = %verified.deployed,
            "NEAR model replica verified"
        ),
        Err(error) => warn!(
            model = target.model,
            instance,
            error = %format!("{error:#}"),
            "NEAR model replica rejected"
        ),
    }
}

/// Read until the stream's first decrypted output before answering, so a model
/// that aborts before releasing anything is answered as an HTTP error.
async fn open_stream(mut state: StreamState) -> Result<Response<Body>, NearError> {
    let first = next_output(&mut state).await.map_err(|error| {
        match error.downcast_ref::<response::ModelAbort>() {
            Some(abort) => aborted_before_output(abort),
            None => NearError::BadResponse(error),
        }
    })?;
    Ok(stream_response(state, first))
}

// 400, 413 and 422 are the buyer's request; 429 and 5xx keep their status;
// anything else from inside the TEE is no answer the buyer can act on.
fn aborted_before_output(abort: &response::ModelAbort) -> NearError {
    let status = abort.code.and_then(|code| StatusCode::from_u16(code).ok());
    match status {
        Some(status)
            if matches!(status.as_u16(), 400 | 413 | 422 | 429) || status.is_server_error() =>
        {
            NearError::Upstream {
                status,
                retry_after: None,
            }
        }
        _ => NearError::BadResponse(anyhow::anyhow!("{abort}")),
    }
}

/// The stream's next decrypted output, or `None` once its end authenticated;
/// the receipt audit starts at the authenticated end, before `[DONE]` goes out.
async fn next_output(state: &mut StreamState) -> anyhow::Result<Option<Bytes>> {
    loop {
        if let Some(failure) = state.decryptor.take_failure() {
            return Err(failure);
        }
        let Some(chunk) = state.upstream.next().await else {
            state.decryptor.finish()?;
            if let Some((connection, pool)) = state.held.take() {
                pool.give_back(connection);
            }
            return Ok(None);
        };
        let bytes = chunk.map_err(|error| anyhow::anyhow!("read NEAR stream: {error}"))?;
        state.response.hasher.update(&bytes);
        let output = state.decryptor.feed(&bytes)?;
        // Before [DONE] goes out: the buyer may drop the body right after it.
        if let (true, Some(id)) = (state.decryptor.ended(), state.decryptor.id()) {
            if let Some(pending) = state.audit.take() {
                let (answered, response) = oneshot::channel();
                state.response.audit = Some(answered);
                let authorization = state.authorization.clone();
                state.verifier.spawn_receipt_audit(
                    id.to_owned(),
                    (pending, response),
                    authorization,
                );
            }
        }
        if !output.is_empty() {
            return Ok(Some(Bytes::from(output)));
        }
    }
}

/// Decrypted SSE out, or an error that ends the body when the stream fails a
/// check.
fn stream_response(state: StreamState, first: Option<Bytes>) -> Response<Body> {
    let rest = futures_util::stream::try_unfold(state, |mut state| async move {
        Ok(next_output(&mut state).await?.map(|output| (output, state)))
    });
    let events = futures_util::stream::iter(first.map(Ok))
        .chain(rest)
        .map_err(|error: anyhow::Error| {
            warn!(cause = %format!("{error:#}"), "NEAR stream aborted");
            std::io::Error::other(format!("{error:#}"))
        });
    let mut response = Response::new(Body::from_stream(events));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    response
}

/// Grow `held` to cover `bytes` (at least one MiB) from the shared budget, or
/// refuse without waiting.
fn reserve(
    budget: &Arc<Semaphore>,
    held: Option<OwnedSemaphorePermit>,
    bytes: usize,
) -> Result<OwnedSemaphorePermit, NearError> {
    let have = held.as_ref().map_or(0, OwnedSemaphorePermit::num_permits);
    let more = bytes.div_ceil(MIB).max(1).saturating_sub(have);
    if more == 0 {
        return held.ok_or(NearError::Busy);
    }
    let added = u32::try_from(more)
        .ok()
        .and_then(|more| Arc::clone(budget).try_acquire_many_owned(more).ok())
        .ok_or(NearError::Busy)?;
    Ok(match held {
        Some(mut held) => {
            held.merge(added);
            held
        }
        None => added,
    })
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Run CPU-bound verification off the async workers.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .context("join NEAR verification task")?
}

/// [`blocking`] for work proportional to `len` bytes, inline when it is small.
async fn offload<T: Send + 'static>(
    len: usize,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    if len < OFFLOAD_BYTES {
        return work();
    }
    blocking(work).await
}

// The budget is released once the body has been delivered or dropped.
fn json_response(json: Bytes, budget: OwnedSemaphorePermit) -> Response<Body> {
    let held = futures_util::stream::poll_fn(move |_| {
        let _budget = &budget;
        std::task::Poll::Ready(None)
    });
    let body = futures_util::stream::iter([Ok::<_, std::io::Error>(json)]).chain(held);
    let mut response = Response::new(Body::from_stream(body));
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

async fn fetch_report(
    sender: &mut SendRequest<Body>,
    target: Option<NearTarget>,
    nonce: &[u8; 32],
) -> Result<Report> {
    let body = fetch_attestation(sender, request::report_request(target, nonce)?).await?;
    blocking(move || serde_json::from_slice(&body).context("decode NEAR attestation report")).await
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
