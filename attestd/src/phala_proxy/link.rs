//! One attested gateway connection and every request sent on it.
//!
//! A request leaves only through [`Link::send`]: it waits until the
//! connection can take the request, then checks the connection's attestation
//! and hands the request over with no await in between. Evidence fetched
//! after the attestation has lapsed first re-attests the same connection,
//! with a request that carries no credential. Nothing here ever opens
//! another connection.

use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use axum::http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};
use tracing::info;

use crate::attested_pool::Attested;
use crate::phala_proxy::ProxyError;
use crate::phala_verify::GATEWAY_HOST;
use crate::tee_evidence::unix_now;

/// The attestation lifetime a connection must have left to take a new
/// inference request.
pub const MIN_REMAINING: u64 = 240;
/// How long a connection may take to accept its next request.
pub(crate) const READY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_EVIDENCE_BYTES: usize = 8 * 1024 * 1024;
/// The bound on one evidence GET once the connection is attested.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// One re-attestation: the report GET, Intel collateral and the compose-hash
/// lookup, each bounded at 10 s.
pub(crate) const REATTEST_BUDGET: Duration = Duration::from_secs(30);
/// How long polling for a receipt may take once the connection is attested.
pub(crate) const RECEIPT_WAIT: Duration = Duration::from_secs(10);
/// Covering a receipt with its session: the session GET, Intel collateral
/// alongside NVIDIA NRAS, then the compose-hash lookup.
pub(crate) const SESSION_BUDGET: Duration = Duration::from_secs(30);
const RECEIPT_POLL: Duration = Duration::from_millis(250);

/// The time requests are checked against, in Unix seconds.
pub trait Clock: Send + Sync + 'static {
    /// The current time.
    ///
    /// # Errors
    ///
    /// Returns an unavailable error when the time cannot be read.
    fn now(&self) -> Result<u64, ProxyError>;
}

/// The system clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Result<u64, ProxyError> {
        unix_now().map_err(ProxyError::unavailable)
    }
}

/// What attesting one connection established.
pub trait Grant: Send + Sync + 'static {
    /// Exclusive deadline for sending under this result, in Unix seconds.
    fn valid_until(&self) -> u64;

    /// Whether a request sent at `sent_at` on its connection is covered.
    fn covers(&self, sent_at: u64) -> bool;

    /// Whether this result may replace `previous` on the same connection.
    fn renews(&self, previous: &Self) -> bool;

    /// The SHA-256 of the TLS key of the connection this was attested on.
    fn spki_sha256(&self) -> [u8; 32];
}

/// A connection to the gateway with nothing sent on it yet.
pub struct Connection {
    pub sender: SendRequest<Body>,
    pub driver: JoinHandle<Result<(), hyper::Error>>,
    pub spki_sha256: [u8; 32],
}

/// A request sent, to verify against its receipt with the response digest.
pub struct Exchange {
    pub model: &'static str,
    pub api_key: String,
    pub receipt_id: String,
    pub sent_at: u64,
    pub request_sha256: [u8; 32],
}

/// The gateway the proxy sends to and verifies against.
#[async_trait]
pub trait Upstream: Send + Sync + 'static {
    /// What attesting a connection established.
    type Grant: Grant;

    /// Open a connection, sending nothing on it. `attempt` counts from 0.
    async fn connect(&self, attempt: usize) -> Result<Connection, ProxyError>;

    /// Attest the connection with one request on `sender` that carries no
    /// credential.
    async fn attest(
        &self,
        sender: &mut SendRequest<Body>,
        spki_sha256: [u8; 32],
    ) -> Result<Self::Grant, ProxyError>;

    /// Verify the receipt for `exchange` and its response digest, fetching
    /// evidence over `link`.
    async fn verify(
        &self,
        link: &mut Link<'_, Self>,
        exchange: &Exchange,
        response_sha256: [u8; 32],
    ) -> Result<(), ProxyError>;
}

/// What a send does when the attestation no longer covers it.
#[derive(Clone, Copy, Debug)]
pub enum OnLapse {
    /// Fail retryably; the send also needs [`MIN_REMAINING`] of
    /// attestation left.
    Fail,
    /// Re-attest the same connection once, then send.
    Reattest,
}

/// One connection, borrowed for the requests of one exchange.
pub struct Link<'a, U: Upstream + ?Sized> {
    upstream: &'a U,
    clock: &'a dyn Clock,
    connection: &'a mut Attested<U::Grant>,
}

impl<'a, U: Upstream + ?Sized> Link<'a, U> {
    pub(crate) fn new(
        upstream: &'a U,
        clock: &'a dyn Clock,
        connection: &'a mut Attested<U::Grant>,
    ) -> Self {
        Self {
            upstream,
            clock,
            connection,
        }
    }

    /// The connection's current grant.
    #[must_use]
    pub fn grant(&self) -> &U::Grant {
        &self.connection.grant
    }

    /// The TLS key of the connection.
    #[must_use]
    pub fn spki_sha256(&self) -> [u8; 32] {
        self.grant().spki_sha256()
    }

    /// The clock requests are checked against.
    #[must_use]
    pub fn clock(&self) -> &'a dyn Clock {
        self.clock
    }

    /// Send `request` once the connection can take it and its attestation
    /// covers the send. Returns the response head and the send time.
    ///
    /// # Errors
    ///
    /// Unavailable when the connection is closed or not ready before the
    /// send, when the attestation has lapsed under [`OnLapse::Fail`], or
    /// when re-attesting fails under [`OnLapse::Reattest`].
    pub async fn send(
        &mut self,
        request: Request<Body>,
        on_lapse: OnLapse,
    ) -> Result<(Response<Incoming>, u64), ProxyError> {
        let mut reattested = false;
        loop {
            match on_lapse {
                OnLapse::Fail => ready_for_inference(self.connection, self.clock).await?,
                OnLapse::Reattest => ready(&mut self.connection.sender).await?,
            }
            let now = self.clock.now()?;
            if self.grant().covers(now) {
                let response = self.connection.sender.send_request(request);
                let response = response.await.map_err(|error| {
                    ProxyError::unavailable(format_args!("send to {GATEWAY_HOST}: {error}"))
                })?;
                return Ok((response, now));
            }
            match on_lapse {
                OnLapse::Reattest if !reattested => {
                    self.reattest().await?;
                    reattested = true;
                }
                OnLapse::Fail | OnLapse::Reattest => {
                    return Err(ProxyError::unavailable(
                        "the connection's attestation lapsed before sending",
                    ))
                }
            }
        }
    }

    /// Re-attest the connection if its attestation no longer covers now.
    /// A connection that closed after its evidence was read whole needs no
    /// further check while its attestation still covers now; once it has
    /// lapsed, the re-attestation fails on the closed connection, so the
    /// verdict is unavailable.
    ///
    /// # Errors
    ///
    /// Unavailable when re-attesting fails.
    pub async fn recheck(&mut self) -> Result<(), ProxyError> {
        self.renew_ahead(Duration::ZERO).await
    }

    /// Re-attest the connection unless its attestation covers now and lasts
    /// at least `horizon` more, so evidence fetched within `horizon` needs
    /// no re-attestation of its own.
    ///
    /// # Errors
    ///
    /// Unavailable when re-attesting fails.
    pub async fn renew_ahead(&mut self, horizon: Duration) -> Result<(), ProxyError> {
        let now = self.clock.now()?;
        let lasting = self.grant().valid_until() >= now.saturating_add(horizon.as_secs());
        if lasting && self.grant().covers(now) {
            return Ok(());
        }
        self.reattest().await
    }

    async fn reattest(&mut self) -> Result<(), ProxyError> {
        let spki_sha256 = self.spki_sha256();
        let attest = self
            .upstream
            .attest(&mut self.connection.sender, spki_sha256);
        let renewed = timeout(REATTEST_BUDGET, attest)
            .await
            .unwrap_or_else(|_| {
                Err(ProxyError::unavailable(format_args!(
                    "not done within {REATTEST_BUDGET:?}"
                )))
            })
            .map_err(|error| ProxyError::unavailable(format_args!("re-attest: {error}")))?;
        if !renewed.renews(self.grant()) {
            return Err(ProxyError::unavailable(
                "re-attestation does not renew the connection's keyset",
            ));
        }
        if !renewed.covers(self.clock.now()?) {
            return Err(ProxyError::unavailable("re-attestation lapsed before use"));
        }
        self.connection.attested_at = Instant::now();
        info!(
            valid_until = renewed.valid_until(),
            "Redpill gateway re-attested on the same connection"
        );
        self.connection.grant = renewed;
        Ok(())
    }

    /// GET `path` under a current attestation and read the whole body. A
    /// re-attestation it needs first is bounded on its own, not by the GET's.
    ///
    /// # Errors
    ///
    /// Unavailable when the fetch cannot complete; a non-success status as
    /// [`ProxyError::Upstream`].
    pub async fn get(&mut self, path: &str, api_key: Option<&str>) -> Result<Bytes, ProxyError> {
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(HOST, GATEWAY_HOST);
        if let Some(key) = api_key {
            request = request.header(AUTHORIZATION, bearer(key)?);
        }
        let request = request
            .body(Body::empty())
            .map_err(|error| ProxyError::unavailable(format_args!("build GET {path}: {error}")))?;
        self.recheck().await?;
        let fetch = async {
            let (response, _) = self.send(request, OnLapse::Reattest).await?;
            read_evidence(path, response).await
        };
        timeout(FETCH_TIMEOUT, fetch).await.unwrap_or_else(|_| {
            Err(ProxyError::unavailable(format_args!(
                "GET {path}: timed out"
            )))
        })
    }
}

/// The `Authorization` value for `key`, kept out of logs.
pub(crate) fn bearer(key: &str) -> Result<HeaderValue, ProxyError> {
    let mut value = HeaderValue::from_str(&format!("Bearer {key}"))
        .map_err(|_| ProxyError::MissingCredential)?;
    value.set_sensitive(true);
    Ok(value)
}

/// Whether `connection` can take a new inference request: it accepts a
/// request within [`READY_TIMEOUT`] and its attestation has at least
/// [`MIN_REMAINING`] left.
///
/// # Errors
///
/// Unavailable naming which of the two it fails.
pub(crate) async fn ready_for_inference<G: Grant>(
    connection: &mut Attested<G>,
    clock: &dyn Clock,
) -> Result<(), ProxyError> {
    ready(&mut connection.sender).await?;
    let now = clock.now()?;
    if connection.grant.valid_until() < now.saturating_add(MIN_REMAINING) {
        return Err(ProxyError::unavailable(format_args!(
            "the connection's attestation has under {MIN_REMAINING} s left"
        )));
    }
    Ok(())
}

/// Wait until `sender` can take a request.
async fn ready(sender: &mut SendRequest<Body>) -> Result<(), ProxyError> {
    match timeout(READY_TIMEOUT, sender.ready()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(ProxyError::unavailable(format_args!(
            "the gateway connection closed: {error}"
        ))),
        Err(_) => Err(ProxyError::unavailable(
            "the gateway connection did not become ready",
        )),
    }
}

/// The whole evidence body. A body delimited only by the connection
/// closing has no framing to show it is complete, so one that ends inside
/// its JSON document was cut off: that is unavailable, not malformed.
async fn read_evidence(path: &str, response: Response<Incoming>) -> Result<Bytes, ProxyError> {
    let (parts, body) = response.into_parts();
    let body = Limited::new(body, MAX_EVIDENCE_BYTES)
        .collect()
        .await
        .map_err(|error| ProxyError::unavailable(format_args!("GET {path}: {error}")))?
        .to_bytes();
    if !parts.status.is_success() {
        return Err(ProxyError::upstream(parts.status));
    }
    if delimited_by_close(&parts.headers) && ends_inside_json(&body) {
        return Err(ProxyError::unavailable(format_args!(
            "GET {path}: the connection closed inside the document"
        )));
    }
    Ok(body)
}

/// Whether a response body ends only when its connection closes.
pub(crate) fn delimited_by_close(headers: &HeaderMap) -> bool {
    let chunked = headers.get_all(TRANSFER_ENCODING).iter().any(|value| {
        value
            .to_str()
            .is_ok_and(|codings| codings.contains("chunked"))
    });
    !chunked && !headers.contains_key(CONTENT_LENGTH)
}

/// Whether `body` stops inside a JSON document.
pub(crate) fn ends_inside_json(body: &[u8]) -> bool {
    serde_json::from_slice::<serde::de::IgnoredAny>(body).is_err_and(|error| error.is_eof())
}

/// GET `path` with no credential, as attestation does before the connection
/// is attested.
///
/// # Errors
///
/// Unavailable when the fetch cannot complete; a non-success status as
/// [`ProxyError::Upstream`].
pub(crate) async fn fetch_unauthenticated(
    sender: &mut SendRequest<Body>,
    path: &str,
) -> Result<Bytes, ProxyError> {
    let request = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(HOST, GATEWAY_HOST)
        .body(Body::empty())
        .map_err(|error| ProxyError::unavailable(format_args!("build GET {path}: {error}")))?;
    let fetch = async {
        ready(sender).await?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| ProxyError::unavailable(format_args!("GET {path}: {error}")))?;
        read_evidence(path, response).await
    };
    timeout(FETCH_TIMEOUT, fetch).await.unwrap_or_else(|_| {
        Err(ProxyError::unavailable(format_args!(
            "GET {path}: timed out"
        )))
    })
}

/// The receipt `id`, polled while the gateway answers that it does not have
/// it yet, for at most [`RECEIPT_WAIT`] in all. The connection is first
/// re-attested unless its attestation outlasts the poll and the session
/// check after it, so neither waits on a re-attestation.
///
/// # Errors
///
/// Unavailable when re-attesting fails, or the receipt is not served in
/// time or cannot be fetched.
pub async fn fetch_receipt<U: Upstream + ?Sized>(
    link: &mut Link<'_, U>,
    id: &str,
    api_key: &str,
) -> Result<Bytes, ProxyError> {
    link.renew_ahead(RECEIPT_WAIT + SESSION_BUDGET).await?;
    let path = format!("/v1/aci/receipts/{id}");
    let poll = async {
        loop {
            match link.get(&path, Some(api_key)).await {
                Err(ProxyError::Upstream {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) => sleep(RECEIPT_POLL).await,
                Err(ProxyError::Upstream { status, .. }) => {
                    return Err(ProxyError::unavailable(format_args!(
                        "receipt {id}: Redpill answered {status}"
                    )))
                }
                result => return result,
            }
        }
    };
    timeout(RECEIPT_WAIT, poll).await.unwrap_or_else(|_| {
        Err(ProxyError::unavailable(format_args!(
            "receipt {id} not served within {RECEIPT_WAIT:?}"
        )))
    })
}
