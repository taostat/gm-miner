//! The NEAR verifier: every NEAR request goes to the NEAR AI Cloud gateway
//! (`cloud-api.near.ai`) as an E2EE v4 envelope sealed to a model key that
//! attestd verified itself, and only the authenticated decrypted answer
//! comes back.
//!
//! Each pooled TLS connection is attested before use: the gateway's TDX
//! report must bind the live TLS key and a fresh nonce. The same report lists
//! the model replicas; their key is used only after their TDX, RTMR3, pinned
//! launcher and OS image, compose-manager and NVIDIA evidence pass (see
//! `evidence`). Only confirmed unsent requests qualify for fresh sealing.

mod checkpoint;
mod deployment;
mod e2ee;
mod error;
mod evidence;
pub(crate) mod lease;
mod receipt;
mod request;
mod response;
mod survey;
pub use survey::Collection;

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use axum::body::{Body, Bytes};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use chrono::DateTime;
use dcap_qvl::collateral::CollateralClient;
use futures_util::{StreamExt as _, TryStreamExt as _};
use http_body_util::{BodyExt as _, Limited};
use hyper::client::conn::http1::SendRequest;
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout, timeout_at, Instant};
use tokio_rustls::TlsConnector;
use tracing::{info, warn};

use crate::attested_pool::{Attested, Lease, Pool, MAX_AGE};
use crate::tee_evidence::{self, nras};
use crate::upstream_proxy::{
    self, blocking, retry_attestation, UpstreamConnection, INFERENCE_TIMEOUT,
};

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
// A small copy can finish inline. Growing a large buffer may also copy its entire prefix.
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
    pub(super) checkpoint: &'static str,
    pub(super) pinned_key: &'static str,
    /// This target's index in [`TARGETS`]; private so every value is one of them.
    slot: usize,
}

pub const TARGETS: [NearTarget; 3] = [
    NearTarget {
        model: "Qwen/Qwen3.8-27B",
        path: CHAT_COMPLETIONS,
        checkpoint: "qwen",
        pinned_key: "89154a43a47684742c3d1753252bb6f49f61da9d8c84fc9b1def2df130cb2d93",
        slot: 0,
    },
    NearTarget {
        model: "z-ai/glm-5.3-flash",
        path: CHAT_COMPLETIONS,
        checkpoint: "glm",
        pinned_key: "5a0210f2442c79355784f9de021985429561da5bacc3a4424b01ac52b7e0caff",
        slot: 1,
    },
    NearTarget {
        model: "black-forest-labs/FLUX.2-klein-4B",
        path: IMAGES_GENERATIONS,
        checkpoint: "flux",
        pinned_key: "aa9e67d1a913f386ccdb4d1de0d4a64f29da3fc99cd1e0982025033a1081c424",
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

#[derive(Clone)]
struct CachedKey {
    coverage: Arc<lease::Coverage>,
    key: ModelKey,
    /// Ten minutes after verification, or the evidence's earliest expiry.
    usable_until: Instant,
    checkpoint_issued_at: u64,
    /// Earliest expiry across Intel collateral, NVIDIA verdicts and the checkpoint.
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
    /// Carry gateway rotation across the backoff that ends a failed refresh.
    gateway_offset: AtomicUsize,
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
    model_keys: &'static [(&'static str, &'static str)],
    checkpoints: Arc<checkpoint::Reader>,
    leases: Arc<lease::Client>,
    survey: Option<Arc<survey::Survey>>,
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
    generation: u64,
    audit: Option<receipt::Pending>,
}

#[derive(Clone)]
enum Review {
    Serving {
        approval: Arc<checkpoint::Approval>,
        denylist: Arc<lease::Denylist>,
    },
    Survey(Arc<survey::Survey>),
}

struct Authenticated {
    replica: ModelAttestation,
    verified: VerifiedReplica,
    boot: String,
}

struct DeploymentPolicy {
    deployed: String,
    revision: u64,
    expires_at: u64,
    observed: Option<checkpoint::View>,
}

enum AuditHash {
    Immediate([u8; 32]),
    Deferred(oneshot::Receiver<[u8; 32]>),
}

/// What a stream's body carries between upstream chunks.
struct StreamState {
    deadline: Instant,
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

    fn with_roots(roots: RootCertStore) -> Result<Self> {
        let tls_config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let checkpoints = checkpoint::Reader::new(
            std::env::var_os("GM_NEAR_SIGNED_CHECKPOINT_DIR").map(Into::into),
        )?;
        #[cfg(test)]
        let leases = lease::Client::with_empty_denylist()?;
        #[cfg(not(test))]
        let leases = lease::Client::for_network("near")?;
        Ok(Self {
            tls: TlsConnector::from(Arc::new(tls_config)),
            collateral: tee_evidence::collateral_client()?,
            nras: nras::NrasClient::new()?,
            targets: Arc::default(),
            revoked: Arc::default(),
            model_keys: &[],
            checkpoints: Arc::new(checkpoints),
            leases: Arc::new(leases),
            survey: None,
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
        // Each preflight must observe its own peer even during a serving refresh.
        let probe = Self {
            targets: Arc::default(),
            ..self.clone()
        };
        let (connection, key) = probe.connect_and_attest(target, ip, true).await?;
        ensure!(
            probe.state(target).pool.usable(&connection)
                && key.is_some_and(|key| probe.usable_key(target, &key)),
            "NEAR preflight evidence expired or connection closed"
        );
        connection.close(PROVIDER).await?;
        let tally = *lock(&probe.state(target).tally);
        Ok(tally)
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

    async fn start(&self, prepared: &Prepared) -> Result<Sent, NearError> {
        self.known_failure(prepared.target)
            .map_err(NearError::Attestation)?;
        let (connection, key) = self
            .checkout(prepared.target, "fresh NEAR connection")
            .await
            .map_err(NearError::Attestation)?;
        self.send(prepared, connection, key).await
    }

    async fn try_forward(&self, request: Request<Body>) -> Result<Response<Body>, NearError> {
        let deadline = Instant::now() + INFERENCE_TIMEOUT;
        let timed_out = |_| NearError::Transport(anyhow::anyhow!("NEAR inference timed out"));
        let prepared = timeout_at(deadline, request::prepare(request, &self.budget))
            .await
            .map_err(timed_out)??;
        let target = prepared.target;
        let response_budget = if prepared.stream {
            None
        } else {
            Some(reserve(&self.budget, None, 0)?)
        };
        let sent = timeout_at(deadline, self.start(&prepared))
            .await
            .map_err(timed_out)??;
        drop((prepared.body, prepared.reservation));
        let billing_id = billing_request_id(sent.response.headers());
        let answer = self.answer(
            target,
            prepared.authorization,
            deadline,
            sent,
            response_budget,
        );
        let response = timeout_at(deadline, answer)
            .await
            .map_err(timed_out)
            .and_then(std::convert::identity)
            .unwrap_or_else(NearError::into_response);
        Ok(with_billing_id(response, billing_id))
    }

    async fn answer(
        &self,
        target: NearTarget,
        authorization: HeaderValue,
        deadline: Instant,
        sent: Sent,
        response_budget: Option<OwnedSemaphorePermit>,
    ) -> Result<Response<Body>, NearError> {
        let status = sent.response.status();
        let retry_after = upstream_proxy::retry_after_secs(sent.response.headers())
            .map(|seconds| seconds.min(MAX_RETRY_AFTER_SECS));
        log_provider(target, sent.response.headers());
        let pool = Arc::clone(&self.state(target).pool);
        if status != StatusCode::OK {
            let body = Lease::new(Body::new(sent.response.into_body()), sent.connection, pool);
            return Err(self
                .upstream_error(target, sent.generation, (status, retry_after), body)
                .await);
        }
        if response_budget.is_none() {
            let state = StreamState {
                deadline,
                upstream: sent.response.into_body().into_data_stream(),
                held: Some((sent.connection, pool)),
                decryptor: StreamDecryptor::new(sent.opener, target.model),
                verifier: self.clone(),
                audit: sent.audit,
                response: ResponseDigest::default(),
                authorization,
            };
            return open_stream(state).await;
        }
        self.complete(target, sent, response_budget, authorization)
            .await
    }

    async fn complete(
        &self,
        target: NearTarget,
        sent: Sent,
        response_budget: Option<OwnedSemaphorePermit>,
        authorization: HeaderValue,
    ) -> Result<Response<Body>, NearError> {
        let pool = &self.state(target).pool;
        let (bytes, budget) = self
            .buffer_response(sent.response.into_body(), response_budget)
            .await?;
        let connection = sent.connection;
        let opener = sent.opener;
        let audited = sent.audit.is_some();
        let (json, id, response_hash, budget) = blocking(move || {
            let (json, id) = response::open_complete(opener, &bytes, target.model, target.chat())?;
            let response_hash = audited.then(|| <[u8; 32]>::from(Sha256::digest(&bytes)));
            Ok((json, id, response_hash, budget))
        })
        .await
        .map_err(NearError::BadResponse)?;
        pool.give_back(connection);
        if let (Some(id), Some(pending), Some(response_hash)) = (id, sent.audit, response_hash) {
            self.spawn_receipt_audit(
                id,
                pending,
                AuditHash::Immediate(response_hash),
                authorization,
            );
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
            let held = reserve(&self.budget, permit, len + len / 2)?;
            let (buffer, held) = append(buffered, data, held).await?;
            buffered = buffer;
            permit = Some(held);
        }
        Ok((Bytes::from(buffered), reserve(&self.budget, permit, 0)?))
    }

    // A fresh connection may verify a new key, so retries require fresh sealing.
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
                generation: cached.generation,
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
        generation: u64,
        (status, retry_after): (StatusCode, Option<u32>),
        body: Lease,
    ) -> NearError {
        if status == StatusCode::MISDIRECTED_REQUEST {
            self.forget_key(target, generation);
        }
        let read = timeout(
            ERROR_BODY_WAIT,
            Limited::new(body, ERROR_BODY_LIMIT).collect(),
        )
        .await;
        if status == StatusCode::MISDIRECTED_REQUEST {
            return NearError::StaleModelKey;
        }
        if let Ok(Ok(collected)) = read {
            if let Ok(Some(refusal)) =
                blocking(move || Ok(error::read_refusal(status, &collected.to_bytes()))).await
            {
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
        self.leases.denylist().await?;
        let pool = &self.state(target).pool;
        let current = self.current_key(target).await;
        if current.is_none() {
            // A model waiting for publication can recover without a GPU collection per poll.
            self.checkpoints.current(target).await?;
        }
        if let Some(mut connection) = take_ready(pool).await {
            if let Some(key) = current {
                return Ok((connection, key));
            }
            match self.refresh_key(target, &mut connection.sender).await {
                Ok(key) => return Ok((connection, key)),
                Err(error) => {
                    connection.retire();
                    self.known_failure(target)?;
                    log_refresh_failure(target, &error);
                }
            }
        }
        self.fresh_connection(target, fresh).await
    }

    /// A ready pooled connection whose gateway is attested, for requests that
    /// need no model key.
    async fn checkout_gateway(&self, target: NearTarget) -> Result<Attested> {
        let pool = &self.state(target).pool;
        if let Some(connection) = take_ready(pool).await {
            return Ok(connection);
        }
        let (connection, _key) = self.connect_and_attest(target, None, false).await?;
        self.ready_fresh_connection(
            target,
            connection,
            "fresh NEAR receipt connection is not ready",
            "fresh NEAR receipt connection expired or closed before use",
        )
        .await
    }

    async fn fresh_connection(
        &self,
        target: NearTarget,
        what: &str,
    ) -> Result<(Attested, CachedKey)> {
        let (connection, key) = self.connect_and_attest(target, None, true).await?;
        let connection = self
            .ready_fresh_connection(
                target,
                connection,
                &format!("{what} is not ready"),
                &format!("{what} expired or closed before inference"),
            )
            .await?;
        let Some(key) = key else {
            connection.retire();
            bail!("NEAR model key was not verified");
        };
        Ok((connection, key))
    }

    async fn ready_fresh_connection(
        &self,
        target: NearTarget,
        mut connection: Attested,
        not_ready: &str,
        expired: &str,
    ) -> Result<Attested> {
        if let Err(error) = wait_for_readiness(&mut connection.sender).await {
            connection.retire();
            return Err(error.context(not_ready.to_owned()));
        }
        if !self.state(target).pool.usable(&connection) {
            connection.retire();
            bail!("{expired}");
        }
        Ok(connection)
    }

    async fn connect_and_attest(
        &self,
        target: NearTarget,
        ip: Option<IpAddr>,
        want_key: bool,
    ) -> Result<(Attested, Option<CachedKey>)> {
        let mut attempt = self.state(target).gateway_offset.load(Ordering::Relaxed);
        retry_attestation(PROVIDER, || {
            let current_attempt = attempt;
            attempt = attempt.wrapping_add(1);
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
        let peer = upstream.peer;
        let mut connection = Attested {
            sender: upstream.sender,
            driver: upstream.driver,
            attested_at: Instant::now(),
            idle_since: None,
            expires_at: None,
            requests: 0,
            approval: None,
        };
        let live_spki = blocking(move || tee_evidence::spki_sha256(upstream.leaf.as_ref()))
            .await
            .context("hash NEAR gateway TLS certificate key")?;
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
            return factory.connect(&self.tls, ip, attempt).await;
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
        let owner = want_key.then(|| self.refresh_owner(target)).flatten();
        let nonce = tee_evidence::random_bytes::<32>();
        let report = fetch_report(
            sender,
            owner.is_some().then_some(target),
            &nonce,
            self.survey.as_deref(),
        )
        .await?;
        let (report, gateway_expiry) = self.verify_gateway_report(report, nonce, live_spki).await?;
        let key = match owner {
            Some(mut slot) => Some(self.store_key(&mut slot, target, report, &nonce).await?),
            None if want_key => Some(self.refresh_key(target, sender).await?),
            None => None,
        };
        Ok((gateway_expiry, key))
    }

    async fn verify_gateway_report(
        &self,
        mut report: Report,
        nonce: [u8; 32],
        live_spki: [u8; 32],
    ) -> Result<(Report, u64)> {
        let (quote, gateway_expiry) = self
            .quote_fields(std::mem::take(&mut report.gateway_attestation.intel_quote))
            .await
            .context("NEAR gateway quote")?;
        let report = blocking(move || {
            evidence::verify_gateway(&report.gateway_attestation, &quote, &nonce, &live_spki)?;
            Ok(report)
        })
        .await?;
        Ok((report, gateway_expiry))
    }

    fn refresh_owner(
        &self,
        target: NearTarget,
    ) -> Option<tokio::sync::MutexGuard<'_, Option<CachedKey>>> {
        self.state(target).key.try_lock().ok().filter(|slot| {
            slot.as_ref()
                .is_none_or(|cached| !self.usable_key(target, cached))
                && self.recent_failure(target).is_none()
        })
    }

    async fn refresh_key(
        &self,
        target: NearTarget,
        sender: &mut SendRequest<Body>,
    ) -> Result<CachedKey> {
        let mut slot = self.state(target).key.lock().await;
        if let Some(cached) = slot
            .as_ref()
            .filter(|cached| self.usable_key(target, cached))
            .cloned()
        {
            return Ok(cached);
        }
        self.known_failure(target)?;
        // The connection's gateway is already attested; only the replicas
        // must be bound to this fresh nonce.
        let nonce = tee_evidence::random_bytes::<32>();
        let report = fetch_report(sender, Some(target), &nonce, self.survey.as_deref()).await?;
        self.store_key(&mut slot, target, report, &nonce).await
    }

    async fn store_key(
        &self,
        slot: &mut Option<CachedKey>,
        target: NearTarget,
        report: Report,
        nonce: &[u8; 32],
    ) -> Result<CachedKey> {
        *slot = None;
        let verified = self.verify_replicas(target, report, nonce).await;
        if verified.is_err() {
            self.state(target)
                .gateway_offset
                .fetch_add(1, Ordering::Relaxed);
        }
        *lock(&self.state(target).failed) = verified
            .as_ref()
            .err()
            .map(|error| (Instant::now(), format!("{error:#}")));
        let (key, checkpoint_issued_at, expires_at, coverage) = verified?;
        let evidence_left =
            Duration::from_secs(expires_at.saturating_sub(tee_evidence::unix_now()?));
        let usable_until = Instant::now() + evidence_left.min(MAX_AGE);
        let cached = CachedKey {
            key,
            usable_until: coverage
                .until
                .map_or(usable_until, |until| usable_until.min(until)),
            coverage: Arc::new(coverage),
            checkpoint_issued_at,
            evidence_expires_at: expires_at,
            generation: self
                .state(target)
                .generation
                .fetch_add(1, Ordering::SeqCst)
                .wrapping_add(1),
        };
        *slot = Some(cached.clone());
        Ok(cached)
    }

    async fn verify_replicas(
        &self,
        target: NearTarget,
        report: Report,
        nonce: &[u8; 32],
    ) -> Result<(ModelKey, u64, u64, lease::Coverage)> {
        let raw = report.model_attestations;
        let replicas = blocking(move || evidence::replicas(raw.as_deref())).await?;
        let denylist = self.leases.denylist().await?;
        // A rollout must apply one policy revision to the entire report.
        let mut review = match &self.survey {
            Some(survey) => Review::Survey(survey.clone()),
            None => Review::Serving {
                approval: self.checkpoints.current(target).await?,
                denylist,
            },
        };
        let jwks = self.nras_keys().await?;
        let replicas =
            futures_util::future::join_all(replicas.into_iter().map(|(key, replica)| {
                let auth = self.authenticate_replica(target, replica, nonce, review.clone());
                async move { (key, auth.await) }
            }))
            .await;
        let pinned = self.pinned_key(target);
        let (replicas, coverage) = match &mut review {
            Review::Serving { approval, denylist } => {
                let (replicas, coverage) = self
                    .leases
                    .extend(target.model, pinned, approval, replicas)
                    .await?;
                *denylist = self.leases.cached_denylist()?;
                (replicas, coverage)
            }
            Review::Survey(_) => (replicas, lease::Coverage::default()),
        };
        let outcomes =
            futures_util::future::join_all(replicas.into_iter().map(|(presented, replica)| {
                let jwks = jwks.as_ref();
                let review = review.clone();
                async move {
                    let (instance, outcome) = match replica {
                        Ok(replica) => {
                            let instance = replica.verified.instance_id.clone();
                            (
                                instance,
                                self.verify_replica(target, replica, nonce, jwks, review)
                                    .await,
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
        let (key, expires_at) = evidence::select_key(&outcomes, pinned)?;
        ensure!(
            !self.is_revoked(&key),
            "NEAR model key {pinned} was revoked"
        );
        let checkpoint_issued_at = match review {
            Review::Serving { approval, .. } => approval.doc.issued,
            Review::Survey(_) => 0,
        };
        Ok((key, checkpoint_issued_at, expires_at, coverage))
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

    fn pinned_key(&self, target: NearTarget) -> &'static str {
        if let Some((_, key)) = self
            .model_keys
            .iter()
            .find(|(model, _)| *model == target.model)
        {
            return key;
        }
        target.pinned_key
    }

    fn recent_failure(&self, target: NearTarget) -> Option<String> {
        lock(&self.state(target).failed)
            .as_ref()
            .filter(|(at, _)| at.elapsed() < REFRESH_BACKOFF)
            .map(|(_, why)| why.clone())
    }

    async fn authenticate_replica(
        &self,
        target: NearTarget,
        replica: Result<ModelAttestation>,
        nonce: &[u8; 32],
        review: Review,
    ) -> Result<Authenticated> {
        let mut replica = replica?;
        let ((quote, quote_expiry), (manager, manager_expiry)) = tokio::try_join!(
            self.quote_fields(std::mem::take(&mut replica.intel_quote)),
            async {
                self.quote_fields(std::mem::take(
                    &mut replica.compose_manager_attestation.quote,
                ))
                .await
                .context("compose-manager quote")
            },
        )?;
        let nonce = *nonce;
        let pinned_key = self.pinned_key(target);
        blocking(move || {
            let mut verified = evidence::verify_identity(
                &replica,
                target.model,
                pinned_key,
                &nonce,
                &quote,
                &manager,
            )?;
            verified.expires_at = quote_expiry.min(manager_expiry);
            let boot = checkpoint::boot(&quote, &manager);
            if let Review::Serving { approval, .. } = review {
                let actions = &mut replica.compose_manager_attestation.actions;
                *actions = Self::checkpoint_actions(
                    &approval,
                    target,
                    &verified,
                    &boot,
                    actions,
                    tee_evidence::unix_now()?,
                )?;
            }
            Ok(Authenticated {
                replica,
                verified,
                boot,
            })
        })
        .await
    }

    async fn verify_replica(
        &self,
        target: NearTarget,
        authenticated: Authenticated,
        nonce: &[u8; 32],
        jwks: Option<&nras::Jwks>,
        review: Review,
    ) -> Result<VerifiedReplica> {
        let (mut verified, policy, request, gpus) =
            Self::replica_evidence(target, authenticated, nonce, review).await?;
        let DeploymentPolicy {
            deployed,
            revision,
            expires_at: policy_expiry,
            observed,
        } = policy;
        let gpu_expiry = self
            .appraise_gpus(request, gpus, nonce, jwks)
            .await
            .context("replica GPU evidence")?;
        verified.deployed = format!("{deployed} (allow-list revision {revision})");
        verified.expires_at = verified.expires_at.min(gpu_expiry).min(policy_expiry);
        ensure!(
            verified.expires_at > tee_evidence::unix_now()?,
            "NEAR evidence expired during verification"
        );
        if let (Some(survey), Some(view)) = (&self.survey, observed) {
            lock(&survey.results).push(view);
        }
        Ok(verified)
    }

    async fn replica_evidence(
        target: NearTarget,
        authenticated: Authenticated,
        nonce: &[u8; 32],
        review: Review,
    ) -> Result<(VerifiedReplica, DeploymentPolicy, Value, usize)> {
        let nonce = *nonce;
        blocking(move || {
            let Authenticated {
                replica,
                verified,
                boot,
            } = authenticated;
            let actions = &replica.compose_manager_attestation.actions;
            let now = tee_evidence::unix_now()?;
            let policy = match review {
                Review::Survey(survey) => {
                    Self::verify_survey(&survey, target, &verified, &boot, actions, now)?
                }
                Review::Serving { approval, denylist } => DeploymentPolicy {
                    deployed: approval.deployments.check_live_with_denylist(
                        actions,
                        target.model,
                        &denylist,
                    )?,
                    revision: approval.deployments.revision(),
                    expires_at: approval.doc.expires,
                    observed: None,
                },
            };
            let (request, gpus) = evidence::gpu_request(&replica, &nonce)?;
            Ok((verified, policy, request, gpus))
        })
        .await
    }

    fn verify_survey(
        survey: &survey::Survey,
        target: NearTarget,
        verified: &VerifiedReplica,
        boot: &str,
        actions: &[Value],
        now: u64,
    ) -> Result<DeploymentPolicy> {
        let observation = survey.observe(
            target.model,
            &verified.instance_id,
            boot,
            &verified.key.hex(),
            checkpoint::project(actions)?,
            now,
        )?;
        let mut view = observation.view;
        view.retain_witnesses(&observation.witnesses);
        Ok(DeploymentPolicy {
            deployed: observation.deployed,
            revision: survey.deployments.revision(),
            expires_at: u64::MAX,
            observed: Some(view),
        })
    }

    fn checkpoint_actions(
        approval: &checkpoint::Approval,
        target: NearTarget,
        verified: &VerifiedReplica,
        boot: &str,
        actions: &[Value],
        now: u64,
    ) -> Result<Vec<Value>> {
        let doc = &approval.doc;
        let key = verified.key.hex();
        let live = checkpoint::project(actions)?;
        let (_, start) =
            deployment::lifetime_start(&live).context("no deployment manager start")?;
        let prior = doc
            .views
            .iter()
            .find(|view| view.is_for(target.model, &verified.instance_id, boot, &key))
            .filter(|view| {
                deployment::lifetime_start(&view.history).is_some_and(|(_, old)| old == start)
            });
        if let Some(prior) = prior {
            Ok(prior.advance(&live, now)?.history)
        } else {
            Ok(live)
        }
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
        request: Value,
        gpus: usize,
        nonce: &[u8; 32],
        jwks: Option<&nras::Jwks>,
    ) -> Result<u64> {
        #[cfg(test)]
        if let Some(factory) = &self.test_factory {
            return factory.gpu_verdict(&request);
        }

        let jwks = jwks.context("NVIDIA NRAS keys were not fetched")?;
        self.nras
            .appraise(request, jwks, &hex::encode(nonce), gpus)
            .await
    }

    /// The quote's appraised fields and the Unix second its collateral expires.
    async fn quote_fields(&self, quote_hex: String) -> Result<(QuoteFields, u64)> {
        let raw = blocking(move || hex::decode(quote_hex).context("decode TDX quote")).await?;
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
        let now = chrono::Utc::now();
        cached.generation == self.state(target).generation.load(Ordering::SeqCst)
            && Instant::now() < cached.usable_until
            && u64::try_from(now.timestamp()).is_ok_and(|seconds| {
                (cached.checkpoint_issued_at..cached.evidence_expires_at).contains(&seconds)
            })
            && cached.coverage.current(&self.leases)
            && !self.is_revoked(&cached.key)
    }

    async fn current_key(&self, target: NearTarget) -> Option<CachedKey> {
        let slot = self.state(target).key.lock().await;
        slot.as_ref()
            .filter(|cached| self.usable_key(target, cached))
            .cloned()
    }

    // A delayed 421 belongs to the generation in flight when it was sent.
    fn forget_key(&self, target: NearTarget, generation: u64) {
        let _ = self.state(target).generation.compare_exchange(
            generation,
            generation.wrapping_add(1),
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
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
        pending: receipt::Pending,
        response: AuditHash,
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
            let response_hash = match response {
                AuditHash::Immediate(hash) => hash,
                AuditHash::Deferred(response) => {
                    let Ok(Ok(hash)) = timeout(ATTESTATION_TIMEOUT, response).await else {
                        warn!(
                            model,
                            id, "NEAR receipt audit skipped: the response never finished"
                        );
                        return;
                    };
                    hash
                }
            };
            let expected = pending.answered(response_hash);
            let result = verifier.audit_receipt(&id, expected, &authorization).await;
            if let Err(error) = result {
                warn!(model, id, error = %format!("{error:#}"), "NEAR receipt is unverified");
            }
        });
    }

    // Revocation requires a contradiction signed by the attested key.
    async fn audit_receipt(
        &self,
        id: &str,
        expected: receipt::Expected,
        authorization: &HeaderValue,
    ) -> Result<()> {
        let target = expected.pending.target;
        let key = expected.pending.key;
        for delay in self.receipt_delays {
            tokio::time::sleep(*delay).await;
            let Some(body) = self.fetch_receipt(target, id, authorization).await? else {
                continue;
            };
            let outcome = blocking(move || receipt::check(&body, &expected)).await?;
            return self.apply_receipt(target, id, key, outcome);
        }
        bail!("NEAR receipt unavailable")
    }

    fn apply_receipt(
        &self,
        target: NearTarget,
        id: &str,
        key: ModelKey,
        outcome: receipt::Outcome,
    ) -> Result<()> {
        match outcome {
            receipt::Outcome::Verified => {
                info!(
                    model = target.model,
                    id, "NEAR receipt matches the sealed request"
                );
                Ok(())
            }
            receipt::Outcome::NotModelSigned(kind) => bail!("NEAR receipt kind {kind}"),
            receipt::Outcome::Contradicted(why) => {
                self.revoke(&key);
                log_contradiction(target, id, key, &why);
                Ok(())
            }
        }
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
        let response = timeout(ATTESTATION_TIMEOUT, connection.sender.send_request(request))
            .await
            .context("NEAR receipt request timed out")?
            .context("send NEAR receipt request")?;
        let status = response.status();
        let pool = Arc::clone(&self.state(target).pool);
        let body = Lease::new(Body::new(response.into_body()), connection, pool);
        Self::receipt_body(status, body).await
    }

    async fn receipt_body(status: StatusCode, body: Lease) -> Result<Option<Bytes>> {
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

fn log_contradiction(target: NearTarget, id: &str, key: ModelKey, why: &str) {
    tracing::error!(model = target.model, id, key = %key.hex(), error = why,
        "NEAR receipt contradicts the sealed request, revoking the model key");
}

fn log_refresh_failure(target: NearTarget, error: &anyhow::Error) {
    warn!(model = target.model, error = %format!("{error:#}"), "NEAR key refresh on a pooled connection failed");
}

fn log_provider(target: NearTarget, headers: &HeaderMap) {
    let Some(served_by) = headers
        .get("x-serving-provider")
        .filter(|value| *value != "near")
    else {
        return;
    };
    warn!(model = target.model, served_by = ?served_by, "NEAR gateway reports another provider");
}

fn log_replica(target: NearTarget, instance: &str, outcome: &Result<VerifiedReplica>) {
    match outcome {
        Ok(verified) => log_verified(target, verified),
        Err(error) => log_rejection(target, instance, error),
    }
}

fn log_rejection(target: NearTarget, instance: &str, error: &anyhow::Error) {
    warn!(model = target.model, instance, error = %format!("{error:#}"), "NEAR model replica rejected");
}

fn log_verified(target: NearTarget, verified: &VerifiedReplica) {
    info!(
        model = target.model,
        instance = %verified.instance_id,
        key = %verified.key.hex(),
        compose_hash = %verified.compose_hash,
        deployed = %verified.deployed,
        "NEAR model replica verified"
    );
}

/// Read until the stream's first decrypted output before answering, so a model
/// that aborts before releasing anything is answered as an HTTP error.
async fn open_stream(state: StreamState) -> Result<Response<Body>, NearError> {
    let first = next_output(state).await.map_err(|error| {
        match error.downcast_ref::<response::ModelAbort>() {
            Some(abort) => aborted_before_output(abort),
            None => NearError::BadResponse(error),
        }
    })?;
    let (first, state) =
        first.ok_or_else(|| NearError::BadResponse(anyhow::anyhow!("empty NEAR stream")))?;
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
async fn next_output(state: StreamState) -> Result<Option<(Bytes, StreamState)>> {
    if state.decryptor.ended() {
        // After authenticated completion only connection reuse and the audit need HTTP EOF.
        let deadline = state.deadline.min(Instant::now() + READY_TIMEOUT);
        return timeout_at(deadline, read_output(state))
            .await
            .unwrap_or(Ok(None));
    }
    timeout_at(state.deadline, read_output(state))
        .await
        .context("NEAR inference timed out")?
}

async fn read_output(mut state: StreamState) -> Result<Option<(Bytes, StreamState)>> {
    loop {
        let Some(chunk) = state.upstream.next().await else {
            state.decryptor.finish()?;
            if let Some((connection, pool)) = state.held.take() {
                pool.give_back(connection);
            }
            return Ok(None);
        };
        let bytes = match chunk {
            Ok(bytes) => bytes,
            Err(_) if state.decryptor.ended() => return Ok(None),
            Err(error) => bail!("read NEAR stream: {error}"),
        };
        let (next, output) = state.consume(bytes).await?;
        state = next;
        if !output.is_empty() {
            return Ok(Some((Bytes::from(output), state)));
        }
    }
}

impl StreamState {
    async fn consume(mut self, bytes: Bytes) -> Result<(Self, Vec<u8>)> {
        let mut decryptor = self.decryptor;
        let mut digest = self.response;
        let (decryptor, digest, output) = blocking(move || {
            digest.hasher.update(&bytes);
            let output = decryptor.feed(&bytes)?;
            Ok((decryptor, digest, output))
        })
        .await?;
        self.decryptor = decryptor;
        self.response = digest;
        if self.decryptor.ended() {
            self.schedule_audit();
        }
        Ok((self, output))
    }

    // A buyer can drop the body as soon as it sees [DONE].
    fn schedule_audit(&mut self) {
        let (Some(id), Some(pending)) = (self.decryptor.id(), self.audit.take()) else {
            return;
        };
        let (answered, response) = oneshot::channel();
        self.response.audit = Some(answered);
        self.verifier.spawn_receipt_audit(
            id.to_owned(),
            pending,
            AuditHash::Deferred(response),
            self.authorization.clone(),
        );
    }
}

/// Decrypted SSE out, or an error that ends the body when the stream fails a
/// check.
fn stream_response(state: StreamState, first: Bytes) -> Response<Body> {
    let rest = futures_util::stream::try_unfold(state, next_output);
    let events =
        futures_util::stream::iter([Ok(first)])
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

async fn append(
    mut buffer: Vec<u8>,
    data: Bytes,
    permit: OwnedSemaphorePermit,
) -> Result<(Vec<u8>, OwnedSemaphorePermit), NearError> {
    let len = buffer.len() + data.len();
    let work = if len > buffer.capacity() {
        len
    } else {
        data.len()
    };
    let copy = move || {
        buffer.extend_from_slice(&data);
        Ok((buffer, permit))
    };
    if work < OFFLOAD_BYTES {
        copy()
    } else {
        blocking(copy).await
    }
    .map_err(NearError::Transport)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// NEAR bills under its inference-id. The GM gateway records the miner response's
// request-id as provider_request_id, independently of its own buyer request ID.
fn billing_request_id(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut ids = headers.get_all("inference-id").iter();
    let id = ids.next()?;
    let bytes = id.as_bytes();
    (ids.next().is_none() && bytes.len() == 36 && uuid::Uuid::try_parse_ascii(bytes).is_ok())
        .then(|| id.clone())
}

fn with_billing_id(mut response: Response<Body>, id: Option<HeaderValue>) -> Response<Body> {
    if let Some(id) = id {
        response.headers_mut().insert("request-id", id);
    }
    response
}

struct ReservedBytes {
    bytes: Bytes,
    _permit: Arc<OwnedSemaphorePermit>,
}

impl AsRef<[u8]> for ReservedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

// HTTP may queue the last frame beyond the lifetime of its body.
fn reserved_body(bytes: Bytes, permit: Arc<OwnedSemaphorePermit>) -> Body {
    Body::from(Bytes::from_owner(ReservedBytes {
        bytes,
        _permit: permit,
    }))
}

fn json_response(json: Bytes, budget: OwnedSemaphorePermit) -> Response<Body> {
    let mut response = Response::new(reserved_body(json, Arc::new(budget)));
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

async fn take_ready(pool: &Pool) -> Option<Attested> {
    while let Some(mut connection) = pool.take() {
        if wait_for_readiness(&mut connection.sender).await.is_ok() && pool.usable(&connection) {
            connection.idle_since = None;
            return Some(connection);
        }
        connection.retire();
    }
    None
}

async fn fetch_report(
    sender: &mut SendRequest<Body>,
    target: Option<NearTarget>,
    nonce: &[u8; 32],
    survey: Option<&survey::Survey>,
) -> Result<Report> {
    let requested = chrono::Utc::now();
    let body = fetch_attestation(sender, request::report_request(target, nonce)?).await?;
    if let (Some(survey), Some(target)) = (survey, target) {
        survey
            .archive(target, nonce, requested, body.clone())
            .await?;
    }
    blocking(move || serde_json::from_slice(&body).context("decode NEAR attestation report")).await
}

async fn fetch_attestation(
    sender: &mut SendRequest<Body>,
    request: Request<Body>,
) -> Result<Bytes> {
    // A single deadline bounds the wait even when the report arrives in fragments.
    timeout(ATTESTATION_TIMEOUT, async {
        let response = sender
            .send_request(request)
            .await
            .context("send NEAR attestation request")?;
        if response.status() != StatusCode::OK {
            bail!("NEAR attestation endpoint returned {}", response.status());
        }
        let collected = Limited::new(response.into_body(), ATTESTATION_LIMIT)
            .collect()
            .await
            .map_err(|error| anyhow::anyhow!("read NEAR attestation response: {error}"))?;
        blocking(move || Ok(collected.to_bytes())).await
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
