//! The loopback HTTP surface: validates a chat request, sends it on an
//! attested gateway connection, and releases the response, or for a stream
//! its usage and `[DONE]`, only after the gateway's receipt for exactly those
//! bytes verifies.
//!
//! A failure has one of two outcomes, set by whether response headers were
//! already sent:
//!
//! - Before headers, it is an HTTP error response: the passed-through
//!   upstream status, 400 or 401 for the caller's request, 502 for rejected
//!   evidence and 503 when evidence could not be obtained.
//! - After headers, which only a stream sends early, the response body
//!   aborts. Content already sent stays sent; the usage frame and `[DONE]`
//!   never are.
//!
//! Evidence is complete once the receipt, and the session when one is
//! fetched, have been read whole. A gateway connection that closes before
//! then makes the evidence unavailable; one that closes after it does not
//! undo a verdict reached on complete evidence while the connection's
//! attestation still covers that verdict. Once the attestation has lapsed,
//! the verdict needs a re-attestation the closed connection cannot give, so
//! the response is unavailable and nothing billable is released.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use axum::http::{HeaderValue, Method, Request, Response, StatusCode};
use futures_util::StreamExt as _;
use http_body_util::{BodyExt as _, LengthLimitError, Limited};
use hyper::body::Incoming;
use serde_json::value::RawValue;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tokio::sync::{Notify, Semaphore};
use tokio::time::{sleep, timeout, timeout_at, Instant};
use tracing::warn;

use crate::attested_pool::{AbortOnDrop, Attested, Pool, PoolLimits};
use crate::phala_proxy::error::UpstreamSignal;
use crate::phala_proxy::link::{
    bearer, delimited_by_close, ends_inside_json, ready_for_inference, Clock, Exchange, Link,
    OnLapse, Upstream, REATTEST_BUDGET, RECEIPT_WAIT, SESSION_BUDGET,
};
use crate::phala_proxy::tail::Tail;
use crate::phala_proxy::{ProxyError, CHAT_COMPLETIONS, SELECTOR_HEADER};
use crate::phala_verify::gateway::GATEWAY_TTL;
use crate::phala_verify::{models, GATEWAY_HOST};
use crate::strict_json::parse_unique_json;
use crate::usage::require_billable;

const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// The most of an upstream error body read to keep its connection.
const MAX_ERROR_BYTES: usize = 64 * 1024;
const ERROR_READ_TIMEOUT: Duration = Duration::from_secs(5);
const RECEIPT_HEADER: &str = "x-receipt-id";
/// Envoy's route timeout for Redpill, in `image/envoy/upstreams/redpill.yaml`.
const ENVOY_ROUTE_TIMEOUT: Duration = Duration::from_secs(1800);
/// Time for the proxy's own answer to reach Envoy before its route times out.
const ANSWER_MARGIN: Duration = Duration::from_secs(5);
/// Verifying a received response: a re-attestation before the receipt, the
/// receipt poll, the session check and a re-attestation after it.
const VERIFY_RESERVE: Duration = Duration::from_secs(
    REATTEST_BUDGET.as_secs()
        + RECEIPT_WAIT.as_secs()
        + SESSION_BUDGET.as_secs()
        + REATTEST_BUDGET.as_secs(),
);
/// Checkout, generation and reading the whole response, so that what is left
/// of Envoy's route timeout always covers verification.
pub(crate) const INFERENCE_BUDGET: Duration = Duration::from_secs(
    ENVOY_ROUTE_TIMEOUT.as_secs() - VERIFY_RESERVE.as_secs() - ANSWER_MARGIN.as_secs(),
);
/// The bound on checking out a connection: searching the pool, waiting for
/// a returned connection or an open slot, and opening and attesting one,
/// every attempt included.
pub const CHECKOUT_DEADLINE: Duration = Duration::from_secs(20);
const OPEN_ATTEMPTS: usize = 3;
/// How many connections may be opened and attested at once.
pub const COLD_OPENS: usize = 4;

pub struct PhalaProxy<U: Upstream> {
    upstream: Arc<U>,
    idle: Arc<Idle<U::Grant>>,
    clock: Arc<dyn Clock>,
    cold_opens: Semaphore,
    checkout_deadline: Duration,
    inference_budget: Duration,
}

/// The idle connections, and a signal each time one is given back, so a
/// request waiting for an open slot can take it instead.
struct Idle<G> {
    pool: Pool<G>,
    returned: Notify,
}

impl<G> Idle<G> {
    fn give_back(&self, connection: Attested<G>) {
        self.pool.give_back(connection);
        self.returned.notify_waiters();
    }
}

struct Prepared {
    model: &'static str,
    api_key: String,
    body: Bytes,
    request_sha256: [u8; 32],
    stream: bool,
}

/// A request in flight on its connection.
struct InFlight<U: Upstream> {
    upstream: Arc<U>,
    idle: Arc<Idle<U::Grant>>,
    clock: Arc<dyn Clock>,
    connection: Attested<U::Grant>,
    exchange: Exchange,
}

impl<U: Upstream> InFlight<U> {
    /// Verify the exchange. The connection goes back to the pool unless the
    /// evidence was rejected.
    async fn verify(self, response_sha256: [u8; 32]) -> Result<(), ProxyError> {
        let Self {
            upstream,
            idle,
            clock,
            mut connection,
            exchange,
        } = self;
        let mut link = Link::new(&*upstream, &*clock, &mut connection);
        let verdict = timeout(VERIFY_RESERVE, async {
            upstream
                .verify(&mut link, &exchange, response_sha256)
                .await?;
            link.recheck().await
        })
        .await
        .unwrap_or_else(|_| Err(ProxyError::unavailable("receipt verification timed out")));
        match &verdict {
            Ok(()) | Err(ProxyError::Unavailable(_)) => idle.give_back(connection),
            Err(_) => connection.retire(),
        }
        verdict
    }
}

impl<U: Upstream> PhalaProxy<U> {
    /// A proxy for `upstream` that reads the time from `clock`.
    pub fn new(upstream: U, clock: Arc<dyn Clock>) -> Self {
        Self::with_clock(
            upstream,
            clock,
            CHECKOUT_DEADLINE,
            COLD_OPENS,
            INFERENCE_BUDGET,
        )
    }

    pub(crate) fn with_clock(
        upstream: U,
        clock: Arc<dyn Clock>,
        checkout_deadline: Duration,
        cold_opens: usize,
        inference_budget: Duration,
    ) -> Self {
        let limits = PoolLimits {
            age: Duration::from_secs(GATEWAY_TTL),
            ..PoolLimits::default()
        };
        Self {
            upstream: Arc::new(upstream),
            idle: Arc::new(Idle {
                pool: Pool::new(limits),
                returned: Notify::new(),
            }),
            clock,
            cold_opens: Semaphore::new(cold_opens),
            checkout_deadline,
            inference_budget,
        }
    }

    #[cfg(test)]
    pub(crate) fn hold_cold_open(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        self.cold_opens.try_acquire().ok()
    }

    #[cfg(test)]
    pub(crate) fn give_back(&self, connection: Attested<U::Grant>) {
        self.idle.give_back(connection);
    }

    #[cfg(test)]
    pub(crate) fn upstream(&self) -> &U {
        &self.upstream
    }

    #[cfg(test)]
    pub(crate) fn upstream_mut(&mut self) -> &mut U {
        Arc::get_mut(&mut self.upstream).unwrap_or_else(|| unreachable!("shared upstream"))
    }

    /// Serve one request; every failure becomes a response naming its cause.
    pub async fn forward(&self, request: Request<Body>) -> Response<Body> {
        self.try_forward(request)
            .await
            .unwrap_or_else(ProxyError::into_response)
    }

    async fn try_forward(&self, request: Request<Body>) -> Result<Response<Body>, ProxyError> {
        let prepared = prepare(request).await?;
        let deadline = Instant::now() + self.inference_budget;
        let sent = async {
            let mut connection = self.checkout().await?;
            connection.requests += 1;
            let upstream = upstream_request(&prepared)?;
            let (response, sent_at) = Link::new(&*self.upstream, &*self.clock, &mut connection)
                .send(upstream, OnLapse::Fail)
                .await?;
            Ok((connection, response, sent_at))
        };
        let (connection, response, sent_at) = timeout_at(deadline, sent)
            .await
            .unwrap_or_else(|_| Err(over_budget()))?;
        let (parts, body) = response.into_parts();
        if !parts.status.is_success() {
            warn!(status = %parts.status, model = prepared.model, "Redpill answered an error");
            let signal = match read_error(body).await {
                Some(body) => {
                    self.idle.give_back(connection);
                    UpstreamSignal::read(&parts.headers, &body)
                }
                None => UpstreamSignal::read(&parts.headers, &[]),
            };
            return Err(ProxyError::Upstream {
                status: parts.status,
                signal,
            });
        }
        let receipt_id = receipt_id(&parts.headers)?;
        let in_flight = InFlight {
            upstream: Arc::clone(&self.upstream),
            idle: Arc::clone(&self.idle),
            clock: Arc::clone(&self.clock),
            connection,
            exchange: Exchange {
                model: prepared.model,
                request_sha256: prepared.request_sha256,
                api_key: prepared.api_key,
                receipt_id,
                sent_at,
            },
        };
        if prepared.stream {
            return Ok(stream_response(body, in_flight, deadline));
        }
        let body = timeout_at(deadline, Limited::new(body, MAX_RESPONSE_BYTES).collect())
            .await
            .map_err(|_| over_budget())?
            .map_err(|error| {
                if error.is::<LengthLimitError>() {
                    ProxyError::rejected(format_args!(
                        "response exceeds {MAX_RESPONSE_BYTES} bytes"
                    ))
                } else {
                    ProxyError::unavailable(format_args!("read Redpill response: {error}"))
                }
            })?
            .to_bytes();
        if delimited_by_close(&parts.headers) && ends_inside_json(&body) {
            return Err(ProxyError::unavailable(
                "the Redpill connection closed inside the completion",
            ));
        }
        require_completion(&body)?;
        in_flight.verify(Sha256::digest(&body).into()).await?;
        Ok(with_content_type(Body::from(body), "application/json"))
    }

    /// A pooled connection that passes [`ready_for_inference`], else a newly
    /// attested one, all within the checkout deadline. While it waits for an
    /// open slot, a connection given back to the pool is taken instead.
    pub(crate) async fn checkout(&self) -> Result<Attested<U::Grant>, ProxyError> {
        timeout(self.checkout_deadline, self.acquire())
            .await
            .unwrap_or_else(|_| {
                Err(ProxyError::unavailable(format_args!(
                    "no gateway connection checked out within {:?}",
                    self.checkout_deadline
                )))
            })
    }

    async fn acquire(&self) -> Result<Attested<U::Grant>, ProxyError> {
        // One slot wait for the whole checkout, so a request woken by a
        // give-back that another takes keeps its place in the queue.
        let slot = self.cold_opens.acquire();
        tokio::pin!(slot);
        loop {
            // Listen before searching, so a give-back between the search and
            // the wait is not missed.
            let returned = self.idle.returned.notified();
            tokio::pin!(returned);
            returned.as_mut().enable();
            if let Some(connection) = self.pooled().await {
                return Ok(connection);
            }
            tokio::select! {
                permit = &mut slot => {
                    let _permit = permit
                        .map_err(|_| ProxyError::unavailable("the proxy is shutting down"))?;
                    if let Some(connection) = self.pooled().await {
                        return Ok(connection);
                    }
                    return self.open().await;
                }
                () = &mut returned => {}
            }
        }
    }

    /// A pooled connection that passes [`ready_for_inference`]; others are
    /// retired.
    async fn pooled(&self) -> Option<Attested<U::Grant>> {
        while let Some(mut connection) = self.idle.pool.take() {
            if ready_for_inference(&mut connection, &*self.clock)
                .await
                .is_ok()
            {
                return Some(connection);
            }
            connection.retire();
        }
        None
    }

    /// Open and attest a connection, retrying only what could not run;
    /// rejected evidence fails at once.
    async fn open(&self) -> Result<Attested<U::Grant>, ProxyError> {
        let mut attempt = 0;
        loop {
            match self.open_once(attempt).await {
                Err(error @ ProxyError::Unavailable(_)) if attempt + 1 < OPEN_ATTEMPTS => {
                    warn!(attempt, error = %error, "Redpill gateway attestation unavailable");
                    attempt += 1;
                    sleep(Duration::from_millis(100 * attempt as u64)).await;
                }
                result => return result,
            }
        }
    }

    async fn open_once(&self, attempt: usize) -> Result<Attested<U::Grant>, ProxyError> {
        let mut opened = self.upstream.connect(attempt).await?;
        // Until the driver moves into `Attested`, whose drop aborts it, a
        // failed or cancelled attestation must not leave it running.
        let unattested = AbortOnDrop::new(opened.driver.abort_handle());
        let grant = self
            .upstream
            .attest(&mut opened.sender, opened.spki_sha256)
            .await?;
        let mut connection = Attested {
            sender: opened.sender,
            driver: opened.driver,
            attested_at: Instant::now(),
            idle_since: None,
            expires_at: None,
            requests: 0,
            grant,
        };
        unattested.disarm();
        ready_for_inference(&mut connection, &*self.clock)
            .await
            .map_err(|error| ProxyError::unavailable(format_args!("new connection: {error}")))?;
        Ok(connection)
    }
}

/// A completion is billed on its `usage`, so it must be a unique-key JSON
/// object with a `choices` array and billable usage, as a stream's tail must.
/// Its bytes are forwarded unchanged.
fn require_completion(body: &[u8]) -> Result<(), ProxyError> {
    let Ok(Value::Object(completion)) = parse_unique_json(body) else {
        return Err(ProxyError::rejected(
            "completion is not a unique-key JSON object",
        ));
    };
    if !completion.get("choices").is_some_and(Value::is_array) {
        return Err(ProxyError::rejected("completion has no choices array"));
    }
    let usage = completion
        .get("usage")
        .ok_or_else(|| ProxyError::rejected("completion has no usage"))?;
    require_billable(usage).map_err(|error| ProxyError::rejected(format_args!("{error:#}")))?;
    Ok(())
}

fn over_budget() -> ProxyError {
    ProxyError::unavailable("Redpill inference did not finish within its budget")
}

/// The upstream error body, if it was read whole within the bounds; only
/// then can its connection take another request.
async fn read_error(body: Incoming) -> Option<Bytes> {
    let read = Limited::new(body, MAX_ERROR_BYTES).collect();
    match timeout(ERROR_READ_TIMEOUT, read).await {
        Ok(Ok(collected)) => Some(collected.to_bytes()),
        Ok(Err(_)) | Err(_) => None,
    }
}

async fn prepare(request: Request<Body>) -> Result<Prepared, ProxyError> {
    let bad = |message: String| ProxyError::BadRequest(message);
    if request.method() != Method::POST || request.uri().path() != CHAT_COMPLETIONS {
        return Err(bad(format!(
            "Redpill is served only at POST {CHAT_COMPLETIONS}, not {} {}",
            request.method(),
            request.uri().path()
        )));
    }
    let mut selectors = request.headers().get_all(SELECTOR_HEADER).iter();
    let (Some(selector), None) = (selectors.next(), selectors.next()) else {
        return Err(bad(format!("Redpill needs exactly one {SELECTOR_HEADER}")));
    };
    let model = models()
        .into_iter()
        .find(|model| selector.as_bytes() == model.as_bytes())
        .ok_or(ProxyError::UnsupportedModel)?;
    let api_key = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|key| !key.is_empty())
        .ok_or(ProxyError::MissingCredential)?
        .to_owned();
    let body = Limited::new(request.into_body(), MAX_REQUEST_BYTES)
        .collect()
        .await
        .map_err(|error| {
            if error.is::<LengthLimitError>() {
                bad(format!("request body exceeds {MAX_REQUEST_BYTES} bytes"))
            } else {
                bad(format!("request body could not be read: {error}"))
            }
        })?
        .to_bytes();
    let Ok(Value::Object(payload)) = parse_unique_json(&body) else {
        return Err(bad(
            "request body is not a unique-key JSON object".to_owned()
        ));
    };
    if payload.get("model").and_then(Value::as_str) != Some(model) {
        return Err(bad(format!("body model must equal the selector {model}")));
    }
    let stream = match payload.get("stream") {
        None | Some(Value::Bool(false) | Value::Null) => false,
        Some(Value::Bool(true)) => true,
        Some(_) => return Err(bad("stream must be a boolean".to_owned())),
    };
    let body = if stream { with_usage(&body)? } else { body };
    Ok(Prepared {
        model,
        api_key,
        request_sha256: Sha256::digest(&body).into(),
        body,
        stream,
    })
}

/// `body` asking for the stream's usage frame: `stream_options.include_usage`
/// set to true. Every byte outside `stream_options` is kept as the caller
/// sent it; an existing `stream_options` object is re-serialized.
fn with_usage(body: &Bytes) -> Result<Bytes, ProxyError> {
    let bad = |message: &str| ProxyError::BadRequest(message.to_owned());
    let text = std::str::from_utf8(body).map_err(|_| bad("request body is not UTF-8"))?;
    let members: std::collections::HashMap<String, &RawValue> =
        serde_json::from_str(text).map_err(|_| bad("request body is not a JSON object"))?;
    let Some(options) = members.get("stream_options") else {
        let open = text
            .find('{')
            .ok_or_else(|| bad("request body is not a JSON object"))?;
        let inserted = r#""stream_options":{"include_usage":true},"#;
        return Ok(splice(text, open + 1..open + 1, inserted));
    };
    let Ok(Value::Object(mut fields)) = parse_unique_json(options.get().as_bytes()) else {
        return Err(bad("stream_options must be an object"));
    };
    if fields.get("include_usage") == Some(&Value::Bool(true)) {
        return Ok(body.clone());
    }
    fields.insert("include_usage".to_owned(), Value::Bool(true));
    let start = options.get().as_ptr() as usize - text.as_ptr() as usize;
    let end = start + options.get().len();
    Ok(splice(text, start..end, &Value::Object(fields).to_string()))
}

fn splice(text: &str, range: std::ops::Range<usize>, inserted: &str) -> Bytes {
    let mut spliced = String::with_capacity(text.len() + inserted.len());
    spliced.push_str(&text[..range.start]);
    spliced.push_str(inserted);
    spliced.push_str(&text[range.end..]);
    Bytes::from(spliced)
}

fn upstream_request(prepared: &Prepared) -> Result<Request<Body>, ProxyError> {
    Request::builder()
        .method(Method::POST)
        .uri(CHAT_COMPLETIONS)
        .header(HOST, GATEWAY_HOST)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, bearer(&prepared.api_key)?)
        .body(Body::from(prepared.body.clone()))
        .map_err(|error| ProxyError::BadRequest(format!("build upstream request: {error}")))
}

/// The receipt id a response names, safe to place in a path.
fn receipt_id(headers: &axum::http::HeaderMap) -> Result<String, ProxyError> {
    let mut values = headers.get_all(RECEIPT_HEADER).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(ProxyError::rejected(
            "response must name exactly one receipt",
        ));
    };
    let id = value.to_str().unwrap_or_default();
    let safe = (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if !safe {
        return Err(ProxyError::rejected("receipt id is not a plain token"));
    }
    Ok(id.to_owned())
}

/// The stream must end by `deadline`, leaving the rest of Envoy's route
/// timeout to verify it. The deadline is checked whenever the caller asks
/// for more, before the upstream is read: a caller that stops reading must
/// not carry the stream past it on data already buffered.
fn stream_response<U: Upstream>(
    body: Incoming,
    in_flight: InFlight<U>,
    deadline: Instant,
) -> Response<Body> {
    let state = Some((body.into_data_stream(), Tail::default(), in_flight));
    let events = futures_util::stream::unfold(state, move |state| async move {
        let (mut upstream, mut tail, in_flight) = state?;
        loop {
            if Instant::now() >= deadline {
                return Some((Err(StreamAbort::Proxy(over_budget()).abort()), None));
            }
            let outcome = match timeout_at(deadline, upstream.next()).await {
                Err(_) => Err(StreamAbort::Proxy(over_budget())),
                Ok(Some(Ok(bytes))) => tail.feed(&bytes).map_err(StreamAbort::Malformed),
                Ok(Some(Err(error))) => Err(StreamAbort::Transport(error)),
                Ok(None) => {
                    return Some((release(tail, in_flight, deadline).await, None));
                }
            };
            match outcome {
                Ok(output) if output.is_empty() => {}
                Ok(output) => {
                    return Some((Ok(Bytes::from(output)), Some((upstream, tail, in_flight))))
                }
                Err(abort) => return Some((Err(abort.abort()), None)),
            }
        }
    });
    with_content_type(Body::from_stream(events), "text/event-stream")
}

/// The held usage and `[DONE]` of a stream that ended by `deadline` and
/// whose receipt verified.
async fn release<U: Upstream>(
    tail: Tail,
    in_flight: InFlight<U>,
    deadline: Instant,
) -> std::io::Result<Bytes> {
    if Instant::now() >= deadline {
        return Err(StreamAbort::Proxy(over_budget()).abort());
    }
    let ended = tail
        .finish()
        .map_err(|error| StreamAbort::Incomplete(error).abort())?;
    in_flight
        .verify(ended.response_sha256)
        .await
        .map_err(|error| StreamAbort::Proxy(error).abort())?;
    Ok(Bytes::from(ended.held))
}

/// Why a stream was cut off after its headers went out. The caller sees
/// only an aborted body; the cause is logged once, by [`StreamAbort::abort`],
/// and kept as the abort's source.
#[derive(Debug, thiserror::Error)]
pub(crate) enum StreamAbort {
    /// Reading the upstream stream failed.
    #[error("read Redpill stream: {0}")]
    Transport(#[source] hyper::Error),
    /// The upstream sent an event the proxy cannot pass on.
    #[error("malformed Redpill stream: {0:#}")]
    Malformed(#[source] anyhow::Error),
    /// The stream ended without its usage frame and `[DONE]`.
    #[error("incomplete Redpill stream: {0:#}")]
    Incomplete(#[source] anyhow::Error),
    /// The inference budget ran out, or the receipt was unavailable or
    /// rejected.
    #[error(transparent)]
    Proxy(ProxyError),
}

/// What a stream abort means for the request, in the proxy's guarantees:
/// evidence or delivery that could not complete, or a response that failed
/// its checks. Neither releases what the request is billed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Unavailable,
    Rejected,
}

impl StreamAbort {
    pub(crate) fn outcome(&self) -> Outcome {
        match self {
            Self::Malformed(_) | Self::Proxy(ProxyError::Rejected(_)) => Outcome::Rejected,
            Self::Transport(_)
            | Self::Incomplete(_)
            | Self::Proxy(
                ProxyError::Unavailable(_)
                | ProxyError::Upstream { .. }
                | ProxyError::BadRequest(_)
                | ProxyError::UnsupportedModel
                | ProxyError::MissingCredential,
            ) => Outcome::Unavailable,
        }
    }

    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Transport(_) => "gm_redpill_stream_transport",
            Self::Malformed(_) => "gm_redpill_stream_malformed",
            Self::Incomplete(_) => "gm_redpill_stream_incomplete",
            Self::Proxy(error) => error.kind(),
        }
    }

    fn abort(self) -> std::io::Error {
        warn!(
            outcome = ?self.outcome(),
            kind = self.kind(),
            cause = %self,
            "Redpill stream aborted"
        );
        std::io::Error::other(self)
    }
}

fn with_content_type(body: Body, content_type: &'static str) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test bodies are local JSON")]
mod tests {
    use super::*;

    fn usage_requested(body: &str) -> String {
        let spliced = with_usage(&Bytes::from(body.to_owned())).unwrap();
        String::from_utf8(spliced.to_vec()).unwrap()
    }

    #[test]
    fn only_include_usage_is_added_to_a_stream_request() {
        let body = r#"{"model":"m","temperature":0.10000000000000001,"stream":true}"#;
        assert_eq!(
            usage_requested(body),
            r#"{"stream_options":{"include_usage":true},"model":"m","temperature":0.10000000000000001,"stream":true}"#
        );
        let body = r#"{"model":"m", "stream_options": {"include_usage": false}, "n": 1e0}"#;
        assert_eq!(
            usage_requested(body),
            r#"{"model":"m", "stream_options": {"include_usage":true}, "n": 1e0}"#
        );
        let body = r#"{"model":"m","stream_options":{"include_usage":true}}"#;
        assert_eq!(usage_requested(body), body);
        let spliced = usage_requested(r#" {"stream_options":{},"model":"m"}"#);
        let value: Value = serde_json::from_str(&spliced).unwrap();
        assert_eq!(value["stream_options"]["include_usage"], true);
        assert!(with_usage(&Bytes::from_static(br#"{"stream_options":[]}"#)).is_err());
    }
}
