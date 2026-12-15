//! Admitting a buyer request, and the only request shapes sent to the gateway.

use std::borrow::Cow;

use anyhow::{Context, Result};
use axum::body::{Body, Bytes};
use axum::http::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_TYPE, HOST};
use axum::http::{HeaderValue, Method, Request, Uri};
use std::sync::Arc;

use http_body_util::BodyExt as _;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::near_verify::e2ee::{self, Envelope, ModelKey, ResponseOpener};
use crate::near_verify::{
    blocking, reserve, target_for_model, NearError, NearTarget, GATEWAY_HOST, SELECTOR_HEADER,
};
use crate::tee_evidence;

/// A buyer request admitted for one target, read in full.
pub(super) struct Prepared {
    pub(super) target: NearTarget,
    pub(super) authorization: HeaderValue,
    pub(super) body: Bytes,
    pub(super) stream: bool,
    /// Budget held for the body and its sealing until the request is sent.
    pub(super) reservation: Arc<OwnedSemaphorePermit>,
}

/// The body fields checked on admission; the body itself is sealed unchanged.
#[derive(Deserialize)]
struct Admission<'a> {
    #[serde(borrow)]
    model: Option<Cow<'a, str>>,
    stream: Option<Value>,
}

/// Admit a request for exactly one target and read its body. Runs before any
/// connection is used or opened.
pub(super) async fn prepare(
    request: Request<Body>,
    budget: &Arc<Semaphore>,
) -> Result<Prepared, NearError> {
    let target = select_target(&request)?;
    let authorization = bearer(&request)?;
    let (body, reservation) = read_body(request.into_body(), budget).await?;
    // The reservation follows any blocking work through cancellation.
    let admitted = body.clone();
    let (stream, reservation) = blocking(move || Ok((admit(&admitted, target)?, reservation)))
        .await
        .map_err(|error| NearError::BadRequest(format!("{error:#}")))?;
    let size = e2ee::sealed_len(body.len(), envelope(target, stream));
    if size > e2ee::MAX_OUTER_BYTES {
        return Err(NearError::PayloadTooLarge { size });
    }
    // The padded frame occupies half the hex envelope during sealing.
    let reservation = Arc::new(reserve(
        budget,
        Some(reservation),
        body.len() + size + size / 2,
    )?);
    Ok(Prepared {
        target,
        authorization,
        body,
        stream,
        reservation,
    })
}

async fn read_body(
    mut incoming: Body,
    budget: &Arc<Semaphore>,
) -> Result<(Bytes, OwnedSemaphorePermit), NearError> {
    let mut reservation = reserve(budget, None, 0)?;
    let mut buffered = Vec::new();
    while let Some(frame) = incoming.frame().await {
        let frame = frame
            .map_err(|error| NearError::BadRequest(format!("read NEAR request body: {error}")))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let size = buffered.len() + data.len();
        // Any body past the outer limit is too large however it would seal.
        if size > e2ee::MAX_OUTER_BYTES {
            return Err(NearError::PayloadTooLarge { size });
        }
        reservation = reserve(budget, Some(reservation), size)?;
        (buffered, reservation) = super::append(buffered, data, reservation).await?;
    }
    let body = Bytes::from(buffered);
    Ok((body, reservation))
}

fn envelope(target: NearTarget, stream: bool) -> Envelope<'static> {
    Envelope {
        path: target.path,
        model: target.model,
        stream: target.chat().then_some(stream),
    }
}

fn select_target(request: &Request<Body>) -> Result<NearTarget, NearError> {
    let mut selectors = request.headers().get_all(SELECTOR_HEADER).iter();
    let (Some(selector), None) = (selectors.next(), selectors.next()) else {
        return Err(NearError::BadRequest(format!(
            "NEAR requests need exactly one {SELECTOR_HEADER}"
        )));
    };
    let selector = selector
        .to_str()
        .map_err(|_| NearError::BadRequest(format!("{SELECTOR_HEADER} is not ASCII")))?;
    let target = target_for_model(selector)
        .ok_or_else(|| NearError::BadRequest(format!("{selector} is not a verified NEAR model")))?;
    if request.method() != Method::POST || request.uri().path() != target.path {
        return Err(NearError::BadRequest(format!(
            "{} is served only at POST {}, not {} {}",
            target.model,
            target.path,
            request.method(),
            request.uri().path()
        )));
    }
    Ok(target)
}

fn bearer(request: &Request<Body>) -> Result<HeaderValue, NearError> {
    request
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
        .ok_or(NearError::MissingCredential)
}

/// The body must be one JSON object naming the target, with no repeated
/// `model` or `stream`. Returns whether the caller asked to stream.
fn admit(body: &[u8], target: NearTarget) -> Result<bool> {
    anyhow::ensure!(
        body.trim_ascii_start().first() == Some(&b'{'),
        "request body is not a JSON object"
    );
    let admission: Admission<'_> =
        serde_json::from_slice(body).context("request body is not a valid JSON object")?;
    anyhow::ensure!(
        admission.model.as_deref() == Some(target.model),
        "body model must equal the selector {}",
        target.model
    );
    stream_flag(target, admission.stream.as_ref())
}

fn stream_flag(target: NearTarget, stream: Option<&Value>) -> Result<bool> {
    match stream {
        None | Some(Value::Null | Value::Bool(false)) => Ok(false),
        Some(Value::Bool(true)) if target.chat() => Ok(true),
        Some(Value::Bool(true)) => anyhow::bail!("{} does not stream", target.model),
        Some(_) => anyhow::bail!("stream must be a boolean"),
    }
}

/// The sealed request ready to send, with what opens and audits its answer.
pub(super) struct Sealed {
    pub request: Request<Body>,
    pub opener: ResponseOpener,
    /// SHA-256 of the envelope, which a chat receipt signs; images get none.
    pub request_hash: Option<[u8; 32]>,
}

/// Seal the exact buyer bytes to `key` and build the only inference request
/// shape ever sent to the gateway.
pub(super) async fn sealed_request(
    prepared: &Prepared,
    key: ModelKey,
) -> Result<Sealed, NearError> {
    let target = prepared.target;
    let envelope = envelope(target, prepared.stream);
    let now = tee_evidence::unix_now().map_err(NearError::Attestation)?;
    let body = prepared.body.clone();
    let reservation = prepared.reservation.clone();
    let (sealed, request_hash) = blocking(move || {
        let _reservation = reservation;
        let sealed = e2ee::seal(&body, &key, envelope, now)?;
        let hash = target.chat().then(|| Sha256::digest(&sealed.body).into());
        Ok((sealed, hash))
    })
    .await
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
        .body(super::reserved_body(
            sealed.body,
            prepared.reservation.clone(),
        ))
        .map_err(|error| {
            NearError::Transport(anyhow::Error::new(error).context("build NEAR request"))
        })?;
    Ok(Sealed {
        request,
        opener: sealed.opener,
        request_hash,
    })
}

/// The gateway's report, with every replica's evidence when `target` is set.
pub(super) fn report_request(
    target: Option<NearTarget>,
    nonce: &[u8; 32],
) -> Result<Request<Body>> {
    let model = target.map_or_else(String::new, |target| format!("model={}&", target.model));
    let uri: Uri = format!(
        "/v1/attestation/report?{model}provider=near&signing_algo=ed25519\
         &include_tls_fingerprint=true&nonce={}",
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

pub(super) fn receipt_request(
    target: NearTarget,
    id: &str,
    authorization: &HeaderValue,
) -> Result<Request<Body>> {
    anyhow::ensure!(
        !id.is_empty()
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)),
        "completion id is not URL-safe"
    );
    let uri: Uri = format!(
        "/v1/signature/{id}?model={}&signing_algo=ed25519",
        target.model
    )
    .parse()
    .context("build NEAR receipt URI")?;
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(HOST, GATEWAY_HOST)
        .header("x-no-aliasing", "true")
        .header(AUTHORIZATION, authorization.clone())
        .body(Body::empty())
        .context("build NEAR receipt request")
}
