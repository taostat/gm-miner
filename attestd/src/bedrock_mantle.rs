//! Fixed Bedrock Mantle Messages adapter for registry-authorized Anthropic models.
//!
//! The inbound Anthropic request is parsed into a bounded, duplicate-aware
//! JSON value. The adapter rewrites only the bound request model and leaves all
//! other body fields for Bedrock to validate. It builds a fresh request to the
//! fixed Mantle hostname and path.
//! The raw AWS response identity is checked before its model field is rewritten
//! to the canonical registry model and before any response bytes are released.

use std::{
    collections::BTreeMap,
    io,
    ops::{Deref, DerefMut},
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    body::{to_bytes, Body, Bytes},
    extract::State,
    http::{
        header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER},
        HeaderMap, HeaderValue, Method, Request, Response, StatusCode,
    },
    routing::any,
    Router,
};
use futures_util::{stream, StreamExt};
use reqwest::{redirect::Policy, Client};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{value::to_raw_value, value::RawValue, Map, Value};

use tokio::{net::TcpListener, sync::RwLock};
use tracing::info;

use crate::bedrock_bindings::{
    read_bounded_body, registry_url_for_network, response_has_content_type, BindingCache,
    BindingLookupFailure, BindingRefreshControl, BindingStore, BindingsSnapshot, BoundedBodyError,
};
use crate::mantle_rejection::{self, MantleRejection, PublicRejection};
use crate::strict_json::parse_unique_json;
use crate::upstream_proxy;
use crate::usage::Counts;
use gm_bedrock_verify::{
    parse_bindings_v1, valid_model_id, BedrockBindingEndpoint, BEDROCK_MANTLE_BINDINGS_PATH,
};

pub const BEDROCK_MANTLE_FEATURE: &str = "bedrock-mantle-model-bindings-v1";
pub const BEDROCK_MANTLE_BIND_ADDR: &str = "127.0.0.1:8085";
pub const BEDROCK_MANTLE_HOST: &str = "bedrock-mantle.us-east-1.api.aws";
pub const BEDROCK_MANTLE_PATH: &str = "/anthropic/v1/messages";
pub const ANTHROPIC_VERSION: &str = "2023-06-01";
pub const EXECUTION_POLICY_HEADER: &str = "x-gm-execution-policy";
pub const EXACT_CANONICAL_NO_REPLAY_POLICY: &str = "exact-canonical-no-replay-v1";
pub const MODEL_BINDING_REVISION_HEADER: &str = "x-gm-model-binding-revision";

const BEDROCK_MANTLE_URL: &str = "https://bedrock-mantle.us-east-1.api.aws/anthropic/v1/messages";
const BEDROCK_BINDINGS_PATH: &str = BEDROCK_MANTLE_BINDINGS_PATH;
pub(crate) const MAX_REQUEST_BODY: usize = 20 * 1024 * 1024;
const MAX_ANTHROPIC_BETA_HEADER_BYTES: usize = 1024;
pub(crate) const MAX_RESPONSE_BODY: usize = 32 * 1024 * 1024;
pub(crate) const MAX_STREAM_PREAMBLE: usize = 64 * 1024;
/// One in-body SSE frame. A thinking block's closing signature frame grows with
/// the thinking (about 75 KB at 32k thinking tokens); 4 MiB leaves wide headroom.
pub(crate) const MAX_STREAM_FRAME: usize = 4 * 1024 * 1024;
pub(crate) const MAX_ERROR_BODY: usize = 64 * 1024;
pub(crate) const ERROR_BODY_WAIT: Duration = Duration::from_secs(5);
const MESSAGES_LOG_TARGET: &str = "gm_miner_attestd::bedrock_messages";
const PROMPT_TOO_LONG: &[u8] = b"prompt is too long";

#[derive(Clone, Copy)]
pub(crate) struct ResponseIdentity<'a> {
    pub endpoint: BedrockBindingEndpoint,
    pub response_model: &'a str,
    pub canonical_model: &'a str,
    pub revision: u64,
}

#[derive(Clone)]
pub struct BedrockMantleState {
    client: Client,
    authorization: HeaderValue,
    #[cfg(test)]
    bindings: Arc<RwLock<MantleBindingStore>>,
    refresh: BindingRefreshControl<MantleBindingStore>,
    #[cfg(test)]
    test_upstream_url: Option<String>,
}

impl BedrockMantleState {
    /// Construct the production transport from the one configured Bedrock API
    /// key. No endpoint, proxy, CA, redirect, region, or AWS account override
    /// is accepted from the process environment.
    ///
    /// # Errors
    ///
    /// Returns an error when the qualified region or key is missing or invalid,
    /// or when the fixed TLS client cannot be initialized.
    pub fn from_environment() -> Result<Self, &'static str> {
        let network = std::env::var("GM_NETWORK").map_err(|_| "missing measured GM_NETWORK")?;
        let registry_url = registry_url_for_network(&network)
            .ok_or("GM_NETWORK must be exactly mainnet or testnet")?;
        let region = std::env::var("BEDROCK_REGION").map_err(|_| "missing Bedrock region")?;
        if region != "us-east-1" {
            return Err("Bedrock Mantle is qualified only in us-east-1");
        }
        let key = std::env::var("BEDROCK_API_KEY").map_err(|_| "missing Bedrock API key")?;
        if key.is_empty() || key.contains(';') {
            return Err("Bedrock API key must be one non-empty value");
        }
        let authorization = HeaderValue::from_str(&format!("Bearer {key}"))
            .map_err(|_| "Bedrock API key is not a valid HTTP credential")?;

        let client = production_http_client()?;
        let bindings = Arc::new(RwLock::new(MantleBindingStore::default()));
        let refresh = BindingRefreshControl::new_with_parser(
            client.clone(),
            network,
            format!("{registry_url}{BEDROCK_BINDINGS_PATH}"),
            bindings.clone(),
            parse_bindings_v1,
        );
        Ok(Self {
            client,
            authorization,
            #[cfg(test)]
            bindings,
            refresh,
            #[cfg(test)]
            test_upstream_url: None,
        })
    }

    #[cfg(test)]
    #[expect(
        clippy::expect_used,
        reason = "test setup uses a fixed local client and credential"
    )]
    fn for_test(url: &str, authorization: &str) -> Self {
        let client = Client::builder()
            .no_proxy()
            .http1_only()
            .pool_max_idle_per_host(0)
            .retry(reqwest::retry::never())
            .redirect(Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
            .expect("test HTTP client");
        let bindings = Arc::new(RwLock::new(MantleBindingStore(
            BindingCache::with_snapshot(tests::test_bindings_payload(), Instant::now()),
        )));
        let refresh = BindingRefreshControl::new_with_parser(
            client.clone(),
            "mainnet".to_owned(),
            format!("https://registry.saygm.com{BEDROCK_BINDINGS_PATH}"),
            bindings.clone(),
            parse_bindings_v1,
        );
        Self {
            client,
            authorization: HeaderValue::from_str(authorization).expect("test credential"),
            bindings,
            refresh,
            test_upstream_url: Some(url.to_owned()),
        }
    }

    #[cfg(test)]
    fn with_test_registry_url(mut self, url: &str) -> Self {
        self.refresh.set_registry_url(url);
        self
    }

    #[cfg(test)]
    async fn refresh_bindings(&self) -> Result<(), &'static str> {
        self.refresh.refresh_bindings().await
    }

    fn start_binding_refresher(&self) {
        self.refresh.start_binding_refresher();
    }
}

#[derive(Default)]
struct MantleBindingStore(BindingCache);

impl Deref for MantleBindingStore {
    type Target = BindingCache;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for MantleBindingStore {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl BindingStore for MantleBindingStore {
    fn cache(&self) -> &BindingCache {
        &self.0
    }

    fn apply_snapshot(
        &mut self,
        snapshot: BindingsSnapshot,
        now: Instant,
    ) -> Result<(), &'static str> {
        self.0.apply(snapshot, now)
    }
}

/// Build the fixed production transport with an explicit TLS crypto provider.
/// Other workspace dependencies can enable multiple rustls providers, so
/// relying on rustls process-wide auto-selection can panic at startup.
fn production_http_client() -> Result<Client, &'static str> {
    production_http_client_with_user_agent("gm-bedrock-mantle-adapter/1")
}

pub(crate) fn production_http_client_with_user_agent(
    user_agent: &str,
) -> Result<Client, &'static str> {
    fixed_http_client(user_agent, true)
}

pub(crate) fn mantle_loopback_client() -> Result<Client, &'static str> {
    fixed_http_client("gm-bedrock-runtime-adapter/1", false)
}

fn fixed_http_client(user_agent: &str, https_only: bool) -> Result<Client, &'static str> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| "failed to configure fixed Bedrock TLS versions")?
            .with_root_certificates(roots)
            .with_no_client_auth();

    // Messages inference is billable. Use one HTTP/1.1 request per new
    // connection, disable reqwest's protocol retry policy, and avoid
    // pooled-connection cancellation retries.
    Client::builder()
        .no_proxy()
        .https_only(https_only)
        .http1_only()
        .pool_max_idle_per_host(0)
        .retry(reqwest::retry::never())
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_mins(30))
        .user_agent(user_agent)
        .use_preconfigured_tls(tls)
        .build()
        .map_err(|_| "failed to initialize fixed Bedrock Mantle transport")
}

#[derive(Clone)]
struct AppState(BedrockMantleState);

/// Bind and serve the private loopback adapter used by Envoy.
///
/// # Errors
///
/// Returns an error if the server stops with an I/O failure.
pub async fn serve(listener: TcpListener, state: BedrockMantleState) -> Result<(), &'static str> {
    state.start_binding_refresher();
    let app = Router::new()
        .route("/v1/messages", any(handle_request))
        .with_state(AppState(state));
    info!(
        bind = BEDROCK_MANTLE_BIND_ADDR,
        "Bedrock Mantle adapter ready"
    );
    axum::serve(listener, app)
        .await
        .map_err(|_| "Bedrock Mantle adapter stopped")
}

async fn handle_request(State(state): State<AppState>, request: Request<Body>) -> Response<Body> {
    match forward_request(state.0, request).await {
        Ok(response) => response,
        Err(error) => error.into_response(BedrockBindingEndpoint::Mantle),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reject {
    Method,
    Path,
    Header,
    BodyTooLarge,
    InvalidBody,
    UnsupportedModel,
    BindingRevision,
    BindingsUnavailable,
    Upstream,
    UpstreamTransport,
    UpstreamHttp(u16),
    UpstreamThrottled { retry_after_secs: Option<u32> },
    UpstreamUnauthorized,
    UpstreamForbidden,
    UpstreamInvalidRequest(Box<PublicRejection>),
    UpstreamTooLarge,
    ModelIdentityMismatch,
}

impl From<BoundedBodyError> for Reject {
    fn from(error: BoundedBodyError) -> Self {
        match error {
            BoundedBodyError::TooLarge => Self::Upstream,
            BoundedBodyError::Transport => Self::UpstreamTransport,
        }
    }
}

impl From<BindingLookupFailure> for Reject {
    fn from(failure: BindingLookupFailure) -> Self {
        match failure {
            BindingLookupFailure::Unavailable => Self::BindingsUnavailable,
            BindingLookupFailure::UnsupportedModel => Self::UnsupportedModel,
            BindingLookupFailure::RevisionMismatch => Self::BindingRevision,
        }
    }
}

impl Reject {
    // Fixed categories only: never log provider bodies, model strings, headers,
    // credentials, or request content.
    fn upstream_diagnostic(&self) -> Option<(&'static str, Option<u16>)> {
        match self {
            Self::Upstream => Some(("upstream_response_invalid", None)),
            Self::UpstreamTransport => Some(("upstream_transport_failed", None)),
            Self::UpstreamHttp(status) => Some(("upstream_http_rejected", Some(*status))),
            Self::UpstreamThrottled { .. } => Some(("upstream_http_rejected", Some(429))),
            Self::UpstreamUnauthorized => Some(("upstream_http_rejected", Some(401))),
            Self::UpstreamForbidden => Some(("upstream_http_rejected", Some(403))),
            Self::UpstreamInvalidRequest(_) => Some(("upstream_http_rejected", Some(400))),
            Self::UpstreamTooLarge => Some(("upstream_http_rejected", Some(413))),
            Self::ModelIdentityMismatch => Some(("model_identity_mismatch", None)),
            _ => None,
        }
    }

    // Public bodies are fixed strings, never provider text: an AWS error can
    // name the account, role or ARN behind the worker's credential. A 400's
    // body is rebuilt from the bounded tokens in `mantle_rejection`. The gm
    // gateway reads the 401/403 bodies' `invalid_api_key` as a provider-account
    // failure on any status; no other body here may carry a drain phrase.
    fn public_error(&self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::Method => (
                StatusCode::METHOD_NOT_ALLOWED,
                "invalid_request_error",
                "Messages requests require POST",
            ),
            Self::Path => (
                StatusCode::NOT_FOUND,
                "invalid_request_error",
                "Messages path or query is not allowed",
            ),
            Self::Header => (
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "Messages request headers are invalid",
            ),
            Self::BodyTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "invalid_request_error",
                "Messages request body exceeds the adapter limit",
            ),
            Self::InvalidBody => (
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "Messages request body is invalid",
            ),
            Self::UnsupportedModel => (
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "Model is not currently approved for this upstream",
            ),
            Self::BindingRevision => (
                StatusCode::CONFLICT,
                "invalid_request_error",
                "Upstream model binding revision is stale or invalid",
            ),
            Self::BindingsUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "api_error",
                "Upstream model bindings are unavailable or stale",
            ),
            Self::UpstreamThrottled { .. } => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_error",
                "The upstream provider throttled the request",
            ),
            Self::UpstreamUnauthorized => (
                StatusCode::UNAUTHORIZED,
                "authentication_error",
                "The upstream provider rejected the worker credential (invalid_api_key)",
            ),
            Self::UpstreamForbidden => (
                StatusCode::FORBIDDEN,
                "permission_error",
                "The upstream provider denied the worker credential access (invalid_api_key)",
            ),
            Self::UpstreamInvalidRequest(rejection) => (
                StatusCode::BAD_REQUEST,
                rejection.error_type,
                "The upstream provider rejected the request as invalid",
            ),
            Self::UpstreamTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "request_too_large",
                "The upstream provider rejected the request size",
            ),
            Self::Upstream
            | Self::UpstreamTransport
            | Self::UpstreamHttp(_)
            | Self::ModelIdentityMismatch => (
                StatusCode::BAD_GATEWAY,
                "api_error",
                "The upstream provider request failed",
            ),
        }
    }

    pub(crate) fn into_response(self, adapter: BedrockBindingEndpoint) -> Response<Body> {
        if let Some((reason, upstream_status)) = self.upstream_diagnostic() {
            tracing::warn!(target: MESSAGES_LOG_TARGET, ?adapter, reason, upstream_status, "Bedrock Messages request rejected");
        }
        let (status, error_type, message) = self.public_error();
        let body = match &self {
            Self::UpstreamInvalidRequest(rejection) => rejection_body(rejection),
            _ => format!("{{\"error\":{{\"type\":\"{error_type}\",\"message\":\"{message}\"}}}}"),
        };
        let mut response = response(status, "application/json", Body::from(body));
        if let Self::UpstreamThrottled {
            retry_after_secs: Some(seconds),
        } = self
        {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

async fn forward_request(
    state: BedrockMantleState,
    request: Request<Body>,
) -> Result<Response<Body>, Reject> {
    if request.method() != Method::POST {
        return Err(Reject::Method);
    }
    if request
        .uri()
        .path_and_query()
        .map(axum::http::uri::PathAndQuery::as_str)
        != Some("/v1/messages")
    {
        return Err(Reject::Path);
    }
    let (requested_binding_revision, anthropic_beta) = validate_inbound_headers(request.headers())?;

    let bytes = to_bytes(request.into_body(), MAX_REQUEST_BODY)
        .await
        .map_err(|_| Reject::BodyTooLarge)?;
    let PreparedRequestBody {
        model,
        stream_response,
        ..
    } = prepare_request_body(&bytes)?;
    let accept = if stream_response {
        "text/event-stream"
    } else {
        "application/json"
    };
    let url = upstream_url({
        #[cfg(test)]
        {
            state.test_upstream_url.as_deref()
        }
        #[cfg(not(test))]
        {
            None
        }
    });
    // This read happens after caller body collection and validation. Keep the
    // read lock through the synchronous model rewrite and request build, then
    // start the provider request immediately; a refresh cannot interleave
    // between the current binding check and request construction.
    let (binding, cache) = state
        .refresh
        .resolve_binding(&model, requested_binding_revision)
        .await?;
    if binding.endpoint != BedrockBindingEndpoint::Mantle {
        return Err(Reject::UnsupportedModel);
    }
    let upstream_body =
        rewrite_model(&bytes, &binding.upstream_model).map_err(|_| Reject::InvalidBody)?;
    let mut upstream_request = state
        .client
        .post(url)
        .header(AUTHORIZATION, state.authorization.clone())
        .header("anthropic-version", ANTHROPIC_VERSION)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, accept);
    if let Some(value) = &anthropic_beta {
        upstream_request = upstream_request.header("anthropic-beta", value.clone());
    }
    let upstream_request = upstream_request
        .body(upstream_body)
        .build()
        .map_err(|_| Reject::Upstream)?;
    drop(cache);
    let upstream = state
        .client
        .execute(upstream_request)
        .await
        .map_err(|_| Reject::UpstreamTransport)?;

    finish_anthropic_response(
        upstream,
        ResponseIdentity {
            endpoint: binding.endpoint,
            response_model: &binding.response_model,
            canonical_model: &binding.model,
            revision: binding.revision,
        },
        stream_response,
        anthropic_beta.as_ref(),
    )
    .await
}

pub(crate) async fn finish_anthropic_response(
    upstream: reqwest::Response,
    identity: ResponseIdentity<'_>,
    stream_response: bool,
    forwarded_beta: Option<&HeaderValue>,
) -> Result<Response<Body>, Reject> {
    if upstream.status() != StatusCode::OK {
        return Err(upstream_rejection(upstream, forwarded_beta).await);
    }
    if stream_response {
        if !response_has_content_type(&upstream, "text/event-stream") {
            return Err(Reject::Upstream);
        }
        let source = upstream
            .bytes_stream()
            .map(|result| {
                result.map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "upstream stream interrupted",
                    )
                })
            })
            .boxed();
        let (preamble, source) =
            validate_stream_identity(source, identity.response_model, identity.canonical_model)
                .await?;
        let first = stream::once(async move { Ok::<Bytes, io::Error>(preamble) });
        let body = Body::from_stream(guard_stream_for(
            first.chain(source).boxed(),
            identity.endpoint,
        ));
        Ok(response_with_binding_revision(
            StatusCode::OK,
            "text/event-stream",
            body,
            identity.revision,
        ))
    } else {
        if !response_has_content_type(&upstream, "application/json") {
            return Err(Reject::Upstream);
        }
        let body = read_bounded_body(upstream, MAX_RESPONSE_BODY).await?;
        let body = canonicalize_response_identity(
            &body,
            identity.response_model,
            identity.canonical_model,
        )?;
        Ok(response_with_binding_revision(
            StatusCode::OK,
            "application/json",
            Body::from(body),
            identity.revision,
        ))
    }
}

fn rejection_body(rejection: &PublicRejection) -> String {
    let mut error = serde_json::Map::new();
    error.insert("type".to_owned(), Value::from(rejection.error_type));
    error.insert(
        "message".to_owned(),
        Value::from(rejection.message.as_str()),
    );
    if let Some(code) = rejection.code {
        error.insert("code".to_owned(), Value::from(code));
    }
    if let Some(param) = &rejection.param {
        error.insert("param".to_owned(), Value::from(param.as_str()));
    }
    serde_json::json!({ "error": error }).to_string()
}

async fn upstream_rejection(
    upstream: reqwest::Response,
    forwarded_beta: Option<&HeaderValue>,
) -> Reject {
    match upstream.status() {
        StatusCode::TOO_MANY_REQUESTS => Reject::UpstreamThrottled {
            retry_after_secs: upstream_proxy::retry_after_secs(upstream.headers()),
        },
        StatusCode::UNAUTHORIZED => Reject::UpstreamUnauthorized,
        StatusCode::FORBIDDEN => Reject::UpstreamForbidden,
        StatusCode::BAD_REQUEST => {
            let body =
                tokio::time::timeout(ERROR_BODY_WAIT, read_bounded_body(upstream, MAX_ERROR_BODY))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
            let forwarded_beta = forwarded_beta.and_then(|value| value.to_str().ok());
            let rejection = MantleRejection::classify(&body, forwarded_beta);
            let upstream_type = mantle_rejection::error_type(&body);
            Reject::UpstreamInvalidRequest(Box::new(rejection.public(upstream_type.as_deref())))
        }
        StatusCode::PAYLOAD_TOO_LARGE => Reject::UpstreamTooLarge,
        status => Reject::UpstreamHttp(status.as_u16()),
    }
}

// Anthropic's context-window refusal; the gm gateway reroutes a 400 carrying
// this phrase to a wider-window route when its capability retry is enabled.
pub(crate) fn signals_prompt_too_long(body: &[u8]) -> bool {
    body.to_ascii_lowercase()
        .windows(PROMPT_TOO_LONG.len())
        .any(|window| window == PROMPT_TOO_LONG)
}

pub(crate) fn validate_inbound_headers(
    headers: &HeaderMap,
) -> Result<(u64, Option<HeaderValue>), Reject> {
    let revision = validate_execution_headers(headers).ok_or(Reject::Header)?;
    let versions = headers
        .get_all("anthropic-version")
        .iter()
        .collect::<Vec<_>>();
    if versions.len() != 1
        || versions[0]
            .to_str()
            .ok()
            .is_none_or(|value| value != ANTHROPIC_VERSION)
    {
        return Err(Reject::Header);
    }
    let anthropic_beta = validate_anthropic_beta_header(headers)?;
    Ok((revision, anthropic_beta))
}

pub(crate) fn validate_execution_headers(headers: &HeaderMap) -> Option<u64> {
    let mut execution_policies = headers.get_all(EXECUTION_POLICY_HEADER).iter();
    if execution_policies
        .next()
        .and_then(|value| value.to_str().ok())
        != Some(EXACT_CANONICAL_NO_REPLAY_POLICY)
        || execution_policies.next().is_some()
    {
        return None;
    }

    let content_types = headers.get_all(CONTENT_TYPE).iter().collect::<Vec<_>>();
    if content_types.len() != 1
        || content_types[0]
            .to_str()
            .ok()
            .is_none_or(|value| !value.eq_ignore_ascii_case("application/json"))
    {
        return None;
    }
    let revisions = headers
        .get_all(MODEL_BINDING_REVISION_HEADER)
        .iter()
        .collect::<Vec<_>>();
    if revisions.len() != 1 {
        return None;
    }
    let revision = revisions[0]
        .to_str()
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|revision| *revision > 0)?;
    if revisions[0].as_bytes() != revision.to_string().as_bytes() {
        return None;
    }
    Some(revision)
}

fn validate_anthropic_beta_header(headers: &HeaderMap) -> Result<Option<HeaderValue>, Reject> {
    let mut values = headers.get_all("anthropic-beta").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Reject::Header);
    }

    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_ANTHROPIC_BETA_HEADER_BYTES
        || bytes.iter().any(|byte| !(0x20..=0x7e).contains(byte))
    {
        return Err(Reject::Header);
    }
    for item in bytes.split(|byte| *byte == b',') {
        let Some(start) = item.iter().position(|byte| *byte != b' ') else {
            return Err(Reject::Header);
        };
        let Some(end) = item.iter().rposition(|byte| *byte != b' ') else {
            return Err(Reject::Header);
        };
        if !item[start..=end].iter().copied().all(is_http_token_byte) {
            return Err(Reject::Header);
        }
    }
    Ok(Some(value.clone()))
}

fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[derive(Debug, PartialEq)]
pub(crate) struct PreparedRequestBody {
    pub(crate) fields: Map<String, Value>,
    pub(crate) model: String,
    pub(crate) stream_response: bool,
}

pub(crate) fn prepare_request_body(bytes: &[u8]) -> Result<PreparedRequestBody, Reject> {
    let value = parse_unique_json(bytes).map_err(|_| Reject::InvalidBody)?;
    let Value::Object(fields) = value else {
        return Err(Reject::InvalidBody);
    };
    let model = fields
        .get("model")
        .and_then(Value::as_str)
        .ok_or(Reject::InvalidBody)?
        .to_owned();
    if !valid_model_id(&model) {
        return Err(Reject::InvalidBody);
    }
    let stream_response = match fields.get("stream") {
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err(Reject::InvalidBody),
        None => false,
    };
    Ok(PreparedRequestBody {
        fields,
        model,
        stream_response,
    })
}

/// Use only after duplicate-aware validation. Serializing the parsed Value
/// would round large integers in tool schemas and tool arguments through f64.
pub(crate) fn rewrite_model(bytes: &[u8], model: &str) -> serde_json::Result<Vec<u8>> {
    rewrite_raw_fields(bytes, |fields| {
        let model = to_raw_value(model)?;
        fields.insert("model".to_owned(), model);
        Ok(())
    })
}

pub(crate) fn rewrite_raw_fields<F>(bytes: &[u8], rewrite: F) -> serde_json::Result<Vec<u8>>
where
    F: FnOnce(&mut BTreeMap<String, Box<RawValue>>) -> serde_json::Result<()>,
{
    let mut fields: BTreeMap<String, Box<RawValue>> = serde_json::from_slice(bytes)?;
    rewrite(&mut fields)?;
    serde_json::to_vec(&fields)
}

pub(crate) fn is_upstream_error(object: &Map<String, Value>) -> bool {
    object.get("error").is_some_and(|error| !error.is_null())
        || object.get("type").and_then(Value::as_str) == Some("error")
}

fn valid_anthropic_usage(usage: Option<&Value>, require_input: bool, require_output: bool) -> bool {
    let Some(usage) = usage.and_then(Value::as_object) else {
        return false;
    };
    // MessageDeltaUsage permits null when the input count is not updated.
    let input_valid = match usage.get("input_tokens") {
        None | Some(Value::Null) => !require_input,
        Some(value) => value.is_u64(),
    };
    input_valid
        && usage
            .get("output_tokens")
            .map_or(!require_output, Value::is_u64)
}

pub(crate) fn canonicalize_response_identity(
    bytes: &[u8],
    expected_raw_model: &str,
    canonical_model: &str,
) -> Result<Vec<u8>, Reject> {
    let value = parse_unique_json(bytes).map_err(|_| Reject::Upstream)?;
    let object = value.as_object().ok_or(Reject::Upstream)?;
    if is_upstream_error(object) || !valid_anthropic_usage(object.get("usage"), true, true) {
        return Err(Reject::Upstream);
    }
    let raw_model = object
        .get("model")
        .and_then(Value::as_str)
        .ok_or(Reject::Upstream)?;
    if raw_model != expected_raw_model {
        return Err(Reject::ModelIdentityMismatch);
    }
    rewrite_model(bytes, canonical_model).map_err(|_| Reject::Upstream)
}

pub(crate) type BoxBodyStream = futures_util::stream::BoxStream<'static, Result<Bytes, io::Error>>;

#[derive(Clone, Copy)]
pub(crate) struct SseFrame {
    pub start: usize,
    pub end: usize,
    pub consumed: usize,
}

#[derive(Clone, Copy)]
pub(crate) enum SseFrameError {
    TooLarge,
}

/// Incrementally finds SSE events while excluding their blank-line separator
/// and any preceding blank lines from the event size.
pub(crate) struct SseFramer {
    buf: bytes::BytesMut,
    frame_start: usize,
    line_start: usize,
    scanned: usize,
    limit: usize,
}

impl SseFramer {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            buf: bytes::BytesMut::new(),
            frame_start: 0,
            line_start: 0,
            scanned: 0,
            limit,
        }
    }

    pub(crate) fn with_buffer(buf: bytes::BytesMut, limit: usize) -> Self {
        Self {
            buf,
            frame_start: 0,
            line_start: 0,
            scanned: 0,
            limit,
        }
    }

    pub(crate) fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    pub(crate) fn buffer(&self) -> &[u8] {
        &self.buf
    }

    pub(crate) fn into_buffer(self) -> bytes::BytesMut {
        self.buf
    }

    pub(crate) fn take(&mut self, len: usize) -> Bytes {
        if len == 0 {
            return Bytes::new();
        }
        let taken = self.buf.split_to(len).freeze();
        self.frame_start -= len;
        self.line_start -= len;
        self.scanned -= len;
        taken
    }

    pub(crate) fn clear(&mut self) {
        self.buf.clear();
        self.frame_start = 0;
        self.line_start = 0;
        self.scanned = 0;
    }

    pub(crate) fn pending_event_bytes(&self) -> usize {
        let line = &self.buf[self.line_start..];
        if line.is_empty() || line == b"\r" {
            if self.line_start == self.frame_start {
                return 0;
            }
            let previous_lf = self.line_start - 1;
            let end =
                previous_lf - usize::from(previous_lf > 0 && self.buf[previous_lf - 1] == b'\r');
            return end.saturating_sub(self.frame_start);
        }
        self.buf
            .len()
            .saturating_sub(self.frame_start)
            .saturating_sub(usize::from(self.buf.last() == Some(&b'\r')))
    }

    pub(crate) fn next_frame(&mut self) -> Result<Option<SseFrame>, SseFrameError> {
        let initial_start = self.frame_start;
        while self.scanned < self.buf.len() {
            let Some(offset) = memchr::memchr(b'\n', &self.buf[self.scanned..]) else {
                self.scanned = self.buf.len();
                break;
            };
            let index = self.scanned + offset;
            let blank_line = index == self.line_start
                || (index == self.line_start + 1 && self.buf[self.line_start] == b'\r');
            self.scanned = index + 1;

            if blank_line {
                if self.frame_start == self.line_start {
                    self.frame_start = index + 1;
                    self.line_start = index + 1;
                    continue;
                }

                let previous_lf = self.line_start - 1;
                let end = previous_lf
                    - usize::from(previous_lf > 0 && self.buf[previous_lf - 1] == b'\r');
                let frame = SseFrame {
                    start: self.frame_start,
                    end,
                    consumed: index + 1,
                };
                if frame.end - frame.start > self.limit {
                    return Err(SseFrameError::TooLarge);
                }
                self.frame_start = frame.consumed;
                self.line_start = frame.consumed;
                self.scanned = frame.consumed;
                return Ok(Some(frame));
            }

            let line_end =
                index - usize::from(index > self.line_start && self.buf[index - 1] == b'\r');
            self.line_start = index + 1;
            if line_end.saturating_sub(self.frame_start) > self.limit {
                return Err(SseFrameError::TooLarge);
            }
        }

        if self.pending_event_bytes() > self.limit {
            return Err(SseFrameError::TooLarge);
        }
        if self.frame_start > initial_start {
            return Ok(Some(SseFrame {
                start: self.frame_start,
                end: self.frame_start,
                consumed: self.frame_start,
            }));
        }
        Ok(None)
    }
}

impl Default for SseFramer {
    fn default() -> Self {
        Self::new(MAX_STREAM_FRAME)
    }
}

pub(crate) fn is_blank_sse(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| matches!(byte, b'\r' | b'\n'))
}

pub(crate) async fn validate_stream_identity(
    mut source: BoxBodyStream,
    expected_raw_model: &str,
    canonical_model: &str,
) -> Result<(Bytes, BoxBodyStream), Reject> {
    let mut framer = SseFramer::new(MAX_STREAM_FRAME);
    let mut preamble = Vec::new();
    let mut preamble_bytes = 0usize;
    loop {
        let Some(next) = source.next().await else {
            return Err(Reject::Upstream);
        };
        let chunk = next.map_err(|_| Reject::UpstreamTransport)?;
        framer.push(&chunk);
        loop {
            let Some(frame) = framer.next_frame().map_err(|_| Reject::Upstream)? else {
                if preamble_bytes.saturating_add(framer.buffer().len()) > MAX_STREAM_PREAMBLE {
                    return Err(Reject::Upstream);
                }
                break;
            };
            if frame.start == frame.end {
                preamble_bytes = preamble_bytes.saturating_add(frame.consumed);
                if preamble_bytes > MAX_STREAM_PREAMBLE {
                    return Err(Reject::Upstream);
                }
                preamble.extend_from_slice(&framer.take(frame.consumed));
                continue;
            }
            preamble_bytes = preamble_bytes.saturating_add(frame.consumed);
            if preamble_bytes > MAX_STREAM_PREAMBLE {
                return Err(Reject::Upstream);
            }
            match parse_sse_preamble_frame(
                &framer.buffer()[frame.start..frame.end],
                expected_raw_model,
                canonical_model,
            )? {
                StreamPreambleEvent::Other => {
                    preamble.extend_from_slice(&framer.take(frame.consumed));
                }
                StreamPreambleEvent::MessageStart(canonical_frame) => {
                    let original = framer.buffer();
                    let capacity = preamble
                        .len()
                        .saturating_add(frame.start)
                        .saturating_add(canonical_frame.len());
                    let capacity = capacity.saturating_add(original.len() - frame.consumed);
                    let mut output = Vec::with_capacity(capacity);
                    output.extend_from_slice(&preamble);
                    output.extend_from_slice(&original[..frame.start]);
                    output.extend_from_slice(&canonical_frame);
                    output.extend_from_slice(&original[frame.consumed..]);
                    return Ok((Bytes::from(output), source));
                }
            }
        }
    }
}

#[derive(Default)]
enum OutputUsage {
    #[default]
    Missing,
    Stale(Counts),
    Current(Counts),
}

impl OutputUsage {
    fn counts(&self) -> Counts {
        match self {
            Self::Missing => Counts::default(),
            Self::Stale(counts) | Self::Current(counts) => *counts,
        }
    }

    fn is_current(&self) -> bool {
        matches!(self, Self::Current(_))
    }

    fn mark_stale(&mut self) {
        if let Self::Current(counts) = self {
            *self = Self::Stale(*counts);
        }
    }

    fn advance(&mut self, next: Counts) -> Result<(), StreamEnd> {
        let mut counts = self.counts();
        counts.advance(next).map_err(|_| StreamEnd::InvalidEvent)?;
        *self = Self::Current(counts);
        Ok(())
    }
}

#[derive(Default)]
enum MessageTerminal {
    #[default]
    Open,
    HeldStop(Bytes),
    Done,
}

#[derive(Default)]
struct MessageStream {
    framer: SseFramer,
    total: usize,
    started: bool,
    output_usage: OutputUsage,
    terminal: MessageTerminal,
}

impl MessageStream {
    fn check_event(&mut self, event: &StreamEvent) -> Result<(), StreamEnd> {
        match event {
            StreamEvent::Empty | StreamEvent::Ping | StreamEvent::Unknown => {}
            StreamEvent::MessageStart(value) if !self.started => {
                self.started = true;
                value
                    .pointer("/message/usage/input_tokens")
                    .and_then(Value::as_u64)
                    .ok_or(StreamEnd::InvalidEvent)?;
            }
            StreamEvent::Other if self.started => {
                self.output_usage.mark_stale();
            }
            StreamEvent::MessageDelta(value) if self.started => {
                if !valid_anthropic_usage(value.get("usage"), false, true) {
                    return Err(StreamEnd::InvalidEvent);
                }
                let output_tokens = value
                    .pointer("/usage/output_tokens")
                    .and_then(Value::as_u64)
                    .ok_or(StreamEnd::InvalidEvent)?;
                let counts = self.output_usage.counts();
                self.output_usage.advance(Counts {
                    prompt: value
                        .pointer("/usage/input_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(counts.prompt),
                    completion: output_tokens,
                })?;
            }
            StreamEvent::MessageStop if self.output_usage.is_current() => {}
            StreamEvent::Error if self.started => {}
            _ => return Err(StreamEnd::InvalidEvent),
        }
        Ok(())
    }

    fn accept(&mut self, chunk: &[u8]) -> Result<Bytes, StreamEnd> {
        self.total = self.total.saturating_add(chunk.len());
        if self.total > MAX_RESPONSE_BODY {
            return Err(StreamEnd::ResponseBodyLimit);
        }
        if !matches!(self.terminal, MessageTerminal::Open) {
            return if is_blank_sse(chunk) {
                Ok(Bytes::new())
            } else {
                Err(StreamEnd::DataAfterTerminal)
            };
        }
        self.framer.push(chunk);
        let mut consumed = 0usize;
        while let Some(frame) = self
            .framer
            .next_frame()
            .map_err(|_| StreamEnd::FrameLimit)?
        {
            if frame.start == frame.end {
                consumed = frame.consumed;
                continue;
            }
            let event_frame = &self.framer.buffer()[frame.start..frame.end];
            let event = parse_stream_event(event_frame).map_err(|_| StreamEnd::InvalidEvent)?;
            self.check_event(&event)?;
            let terminal = matches!(event, StreamEvent::MessageStop | StreamEvent::Error);
            if terminal {
                if !is_blank_sse(&self.framer.buffer()[frame.consumed..]) {
                    return Err(StreamEnd::DataAfterTerminal);
                }
                if matches!(event, StreamEvent::Error) {
                    self.terminal = MessageTerminal::Done;
                    return Ok(self.framer.take(frame.consumed));
                }
                let terminal_frame =
                    Bytes::copy_from_slice(&self.framer.buffer()[frame.start..frame.consumed]);
                let preceding = Bytes::copy_from_slice(&self.framer.buffer()[..frame.start]);
                self.framer.clear();
                self.terminal = MessageTerminal::HeldStop(terminal_frame);
                return Ok(preceding);
            }
            consumed = frame.consumed;
        }
        Ok(self.framer.take(consumed))
    }
}

/// Release complete validated events and require output usage before success.
fn guard_stream_for(source: BoxBodyStream, adapter: BedrockBindingEndpoint) -> BoxBodyStream {
    // Hold message_stop until EOF confirms no later event follows it.
    stream::try_unfold(
        (source.fuse(), MessageStream::default()),
        move |(mut source, mut state)| async move {
            while let Some(chunk) = source.next().await {
                let chunk =
                    chunk.map_err(|_| StreamEnd::UpstreamInterrupted.into_error(adapter))?;
                let validated = state
                    .accept(&chunk)
                    .map_err(|end| end.into_error(adapter))?;
                if !validated.is_empty() {
                    return Ok(Some((validated, (source, state))));
                }
            }
            match std::mem::replace(&mut state.terminal, MessageTerminal::Done) {
                MessageTerminal::HeldStop(frame) => Ok(Some((frame, (source, state)))),
                MessageTerminal::Done => Ok(None),
                MessageTerminal::Open => Err(StreamEnd::MissingTerminal.into_error(adapter)),
            }
        },
    )
    .boxed()
}

/// Why [`guard_stream`] ended a response body early. Logged by name only:
/// no event bytes or sizes from the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamEnd {
    ResponseBodyLimit,
    DataAfterTerminal,
    InvalidEvent,
    FrameLimit,
    MissingTerminal,
    UpstreamInterrupted,
}

impl StreamEnd {
    fn reason(self) -> &'static str {
        match self {
            Self::ResponseBodyLimit => "response_body_limit",
            Self::DataAfterTerminal => "data_after_terminal",
            Self::InvalidEvent => "invalid_event",
            Self::FrameLimit => "frame_limit",
            Self::MissingTerminal => "missing_terminal",
            Self::UpstreamInterrupted => "upstream_interrupted",
        }
    }

    fn into_error(self, adapter: BedrockBindingEndpoint) -> io::Error {
        tracing::warn!(
            target: MESSAGES_LOG_TARGET,
            ?adapter,
            reason = self.reason(),
            "Bedrock Messages stream ended early"
        );
        let (kind, message) = match self {
            Self::ResponseBodyLimit | Self::InvalidEvent => {
                (io::ErrorKind::InvalidData, "invalid upstream event stream")
            }
            Self::DataAfterTerminal => (
                io::ErrorKind::InvalidData,
                "data follows terminal upstream event",
            ),
            Self::FrameLimit => (io::ErrorKind::InvalidData, "oversized upstream event frame"),
            Self::MissingTerminal => (
                io::ErrorKind::UnexpectedEof,
                "upstream event stream ended without a terminal event",
            ),
            Self::UpstreamInterrupted => (
                io::ErrorKind::ConnectionReset,
                "upstream stream interrupted",
            ),
        };
        io::Error::new(kind, message)
    }
}

enum StreamEvent {
    Empty,
    Ping,
    MessageStart(Value),
    MessageDelta(Value),
    MessageStop,
    Error,
    Other,
    Unknown,
}

fn parse_stream_event(frame: &[u8]) -> Result<StreamEvent, Reject> {
    let text = std::str::from_utf8(frame).map_err(|_| Reject::Upstream)?;
    let mut lines = text
        .trim_end_matches('\r')
        .lines()
        .flat_map(|line| {
            let comment = line.starts_with(':');
            // A bare CR ends a comment. Keep JSON together for the start rewrite.
            line.splitn(if comment { usize::MAX } else { 1 }, '\r')
                .map(move |part| (part, comment))
        })
        .peekable();
    let mut primary = StreamEvent::Empty;
    while lines.peek().is_some() {
        let (event, visible) = parse_message_fields(&mut lines)?;
        // LF-based readers see a whole comment line. Only independent,
        // optional events may be invisible to them.
        match event {
            StreamEvent::Empty => {}
            _ if matches!(primary, StreamEvent::MessageStop | StreamEvent::Error) => {
                return Err(Reject::Upstream);
            }
            StreamEvent::Ping | StreamEvent::Unknown if !visible => {}
            _ if visible && matches!(primary, StreamEvent::Empty) => primary = event,
            _ => return Err(Reject::Upstream),
        }
    }
    Ok(primary)
}

fn parse_message_fields<'a>(
    lines: &mut impl Iterator<Item = (&'a str, bool)>,
) -> Result<(StreamEvent, bool), Reject> {
    let mut event = None;
    let mut data = None;
    let mut field_after_comment = false;
    let mut visible = false;
    for (line, after_comment) in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with(':') {
            continue;
        }
        // LF-based readers see only the comment. SSE metadata and unknown
        // fields cannot change the dispatched event name or data.
        if after_comment && !matches!(line.split(':').next(), Some("event" | "data")) {
            continue;
        }
        field_after_comment |= after_comment;
        visible |= !after_comment;
        let field = line.trim_end_matches('\r');
        if let Some(value) = field.strip_prefix("event:") {
            // SSE removes at most one ASCII space after the colon.
            if value.contains('\r')
                || event
                    .replace(value.strip_prefix(' ').unwrap_or(value))
                    .is_some()
            {
                return Err(Reject::Upstream);
            }
        } else if let Some(value) = field.strip_prefix("data:") {
            if data.is_some() || value.contains("\r\r") {
                return Err(Reject::Upstream);
            }
            data = Some(value.trim_start_matches([' ', '\t']).as_bytes());
        } else {
            return Err(Reject::Upstream);
        }
        // lines() consumed CRLF, so another CR ends this event.
        if field.len() != line.len() {
            break;
        }
    }
    // Only a ping can omit one of its fields from the LF-based view.
    if field_after_comment && visible && event != Some("ping") {
        return Err(Reject::Upstream);
    }
    // A bare CR ends an SSE line even where JSON accepts it as whitespace.
    // Only message_start is rewritten onto a fresh data line before release.
    if data.is_some_and(|bytes| bytes.contains(&b'\r')) && event != Some("message_start") {
        return Err(Reject::Upstream);
    }
    let Some(event) = event else {
        return if data.is_none() {
            Ok((StreamEvent::Empty, false))
        } else {
            Err(Reject::Upstream)
        };
    };
    if event == "ping" && data.is_none_or(<[u8]>::is_empty) {
        return Ok((StreamEvent::Ping, visible));
    }
    let data = data.ok_or(Reject::Upstream)?;
    let value = parse_unique_json(data).map_err(|_| Reject::Upstream)?;
    let object = value.as_object().ok_or(Reject::Upstream)?;
    if event.is_empty()
        || object.get("type").and_then(Value::as_str) != Some(event)
        || (event != "error" && is_upstream_error(object))
    {
        return Err(Reject::Upstream);
    }
    let parsed = match event {
        "ping" => StreamEvent::Ping,
        "message_start" => StreamEvent::MessageStart(value),
        "message_stop" => StreamEvent::MessageStop,
        "error" => StreamEvent::Error,
        "message_delta" => StreamEvent::MessageDelta(value),
        "content_block_start" | "content_block_delta" | "content_block_stop" => StreamEvent::Other,
        _ => StreamEvent::Unknown,
    };
    Ok((parsed, visible))
}

enum StreamPreambleEvent {
    MessageStart(Vec<u8>),
    Other,
}

fn parse_sse_preamble_frame(
    frame: &[u8],
    expected_raw_model: &str,
    canonical_model: &str,
) -> Result<StreamPreambleEvent, Reject> {
    let value = match parse_stream_event(frame)? {
        StreamEvent::MessageStart(value) => value,
        StreamEvent::Empty | StreamEvent::Ping | StreamEvent::Unknown => {
            return Ok(StreamPreambleEvent::Other);
        }
        _ => return Err(Reject::Upstream),
    };
    let message = value
        .get("message")
        .and_then(Value::as_object)
        .ok_or(Reject::Upstream)?;
    if is_upstream_error(message) || !valid_anthropic_usage(message.get("usage"), true, false) {
        return Err(Reject::Upstream);
    }
    let raw_model = message
        .get("model")
        .and_then(Value::as_str)
        .ok_or(Reject::Upstream)?;
    if raw_model != expected_raw_model {
        return Err(Reject::ModelIdentityMismatch);
    }
    // Preserve the original JSON values at both levels of the start event.
    let data = stream_data_payload(frame)?;
    let event: BTreeMap<String, Box<RawValue>> =
        serde_json::from_slice(data).map_err(|_| Reject::Upstream)?;
    let raw = event.get("message").ok_or(Reject::Upstream)?;
    let message = rewrite_raw_fields(raw.get().as_bytes(), |fields| {
        let model = to_raw_value(canonical_model)?;
        fields.insert("model".to_owned(), model);
        Ok(())
    })
    .map_err(|_| Reject::Upstream)?;
    let message: Box<RawValue> = serde_json::from_slice(&message).map_err(|_| Reject::Upstream)?;
    let data = rewrite_raw_fields(data, |fields| {
        fields.insert("message".to_owned(), message);
        Ok(())
    })
    .map_err(|_| Reject::Upstream)?;
    let mut data = String::from_utf8(data).map_err(|_| Reject::Upstream)?;
    // RawValue preserves JSON whitespace. A literal CR ends the SSE data
    // line, while a CR inside a JSON string is escaped and stays intact.
    data.retain(|ch| ch != '\r');
    Ok(StreamPreambleEvent::MessageStart(
        format!("event: message_start\ndata: {data}\n\n").into_bytes(),
    ))
}

fn stream_data_payload(frame: &[u8]) -> Result<&[u8], Reject> {
    let text = std::str::from_utf8(frame).map_err(|_| Reject::Upstream)?;
    let mut data = None;
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(value) = line.strip_prefix("data:") {
            if data.is_some() {
                return Err(Reject::Upstream);
            }
            data = Some(value.trim_start_matches([' ', '\t']).as_bytes());
        }
    }
    data.ok_or(Reject::Upstream)
}

pub(crate) fn response(
    status: StatusCode,
    content_type: &'static str,
    body: Body,
) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

pub(crate) fn response_with_binding_revision(
    status: StatusCode,
    content_type: &'static str,
    body: Body,
    revision: u64,
) -> Response<Body> {
    let mut response = response(status, content_type, body);
    if let Ok(value) = HeaderValue::from_str(&revision.to_string()) {
        response
            .headers_mut()
            .insert(MODEL_BINDING_REVISION_HEADER, value);
    }
    response
}

fn upstream_url(test_override: Option<&str>) -> &str {
    test_override.unwrap_or(BEDROCK_MANTLE_URL)
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test assertions use known-valid fixtures"
)]
mod tests {
    use super::*;
    use crate::bedrock_bindings::{
        next_delay, BindingRefreshStatus, BindingsSnapshot, ModelBinding, BINDINGS_FRESHNESS_TTL,
        BINDINGS_ON_DEMAND_MIN_INTERVAL,
    };
    use crate::gateway_contract::signals_drain;
    use crate::mantle_rejection::{FieldProblem, SUPPLIER_NAMES};
    use crate::test_support::capture_log;
    use axum::{
        body::to_bytes,
        routing::{get, post},
    };
    use gm_bedrock_verify::{
        parse_bindings_v2, BedrockApiFormat, BEDROCK_BINDINGS_PATH as BEDROCK_RUNTIME_BINDINGS_PATH,
    };
    use serde_json::json;
    use tokio::sync::watch;
    use tokio::task::JoinHandle;

    const TEST_MODEL_A: &str = "test-model-a";
    const TEST_SELECTOR_A: &str = "anthropic.test-model-a-v1";
    const TEST_RESPONSE_MODEL_A: &str = "test-model-a-provider-echo";
    const TEST_MODEL_REVISION_A: u64 = 7;

    fn guard_stream(source: BoxBodyStream) -> BoxBodyStream {
        guard_stream_for(source, BedrockBindingEndpoint::Mantle)
    }

    fn mantle_row(model: &str, selector: &str, echo: &str, revision: u64) -> ModelBinding {
        ModelBinding {
            provider: "anthropic".to_owned(),
            endpoint: BedrockBindingEndpoint::Mantle,
            api_format: BedrockApiFormat::AnthropicMessages,
            region: "us-east-1".to_owned(),
            verify_regions: vec!["us-east-1".to_owned()],
            retention_modes: Vec::new(),
            model: model.to_owned(),
            upstream_model: selector.to_owned(),
            response_model: echo.to_owned(),
            revision,
        }
    }

    pub(super) fn test_bindings_payload() -> BindingsSnapshot {
        let binding = mantle_row(
            TEST_MODEL_A,
            TEST_SELECTOR_A,
            TEST_RESPONSE_MODEL_A,
            TEST_MODEL_REVISION_A,
        );
        BindingsSnapshot {
            network: "mainnet".to_owned(),
            revision: 10,
            bindings: BTreeMap::from([(TEST_MODEL_A.to_owned(), binding)]),
        }
    }

    const VALID_BODY: &str = r#"{"model":"test-model-a","max_tokens":32,"messages":[{"role":"user","content":"hello"}]}"#;

    #[test]
    fn production_transport_initializes_with_explicit_crypto_provider() {
        assert!(production_http_client().is_ok());
    }

    #[test]
    fn request_model_is_validated_and_left_for_registry_binding_rewrite() {
        let prepared = prepare_request_body(VALID_BODY.as_bytes()).expect("body");
        assert_eq!(prepared.model, TEST_MODEL_A);
        assert_eq!(prepared.fields["messages"][0]["content"], "hello");
        assert!(!prepared.stream_response);
        for model in ["anthropic/test-model-a", "bad model"] {
            let body = VALID_BODY.replace(TEST_MODEL_A, model);
            assert_eq!(
                prepare_request_body(body.as_bytes()),
                Err(Reject::InvalidBody)
            );
        }
        let selector_looking_canonical = VALID_BODY.replace(TEST_MODEL_A, "anthropic.test-model-a");
        assert!(prepare_request_body(selector_looking_canonical.as_bytes()).is_ok());
    }

    #[test]
    fn messages_request_body_accepts_large_tool_schema_integers() {
        let body = br#"{"model":"test-model-a","max_tokens":32,"messages":[{"role":"user","content":"hello"}],"tools":[{"name":"check_value","input_schema":{"type":"object","properties":{"value":{"type":"number","exclusiveMaximum":18446744073709551616}}}}]}"#;
        let prepared = prepare_request_body(body).expect("Messages body");
        let default_value: Value = serde_json::from_slice(body).expect("serde_json body");
        assert_eq!(Value::Object(prepared.fields), default_value);
    }

    #[test]
    fn request_parser_rejects_invalid_json_and_ambiguous_route_controls() {
        for invalid in [
            "not json",
            "[]",
            "{}",
            r#"{"max_tokens":32}"#,
            r#"{"model":"bad/model"}"#,
            r#"{"model":"test-model-a","stream":"true"}"#,
            r#"{"model":"test-model-a","model":"test-model-b"}"#,
        ] {
            assert_eq!(
                prepare_request_body(invalid.as_bytes()),
                Err(Reject::InvalidBody),
                "{invalid}"
            );
        }
    }

    #[test]
    fn parser_rejects_duplicate_selectors_and_nested_duplicate_fields() {
        let duplicate_model = br#"{"model":"test-model-a","model":"test-model-b","max_tokens":32,"messages":[{"role":"user","content":"x"}]}"#;
        assert_eq!(
            prepare_request_body(duplicate_model),
            Err(Reject::InvalidBody)
        );
        let duplicate_nested = br#"{"model":"test-model-a","max_tokens":32,"messages":[{"role":"user","content":[{"type":"text","text":"a","text":"b"}]}]}"#;
        assert_eq!(
            prepare_request_body(duplicate_nested),
            Err(Reject::InvalidBody)
        );
    }

    #[tokio::test]
    async fn mantle_serves_from_v1_when_the_v2_route_returns_not_found() {
        let (state, upstream_calls) = test_state().await;
        *state.bindings.write().await = MantleBindingStore::default();
        let registry = MockBindingRegistry::start(&test_bindings_payload(), false).await;
        let v2_response = Client::new()
            .get(registry.v2_url())
            .send()
            .await
            .expect("v2 registry route");
        assert_eq!(v2_response.status(), StatusCode::NOT_FOUND);
        let v2_calls_before = registry.v2_calls();
        let state = registry.attach(state);

        let response = handle_request(
            State(AppState(state)),
            request_with_revision("/v1/messages", VALID_BODY, "7"),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(registry.calls(), 1);
        assert_eq!(registry.v2_calls(), v2_calls_before);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn rejected_v2_runtime_row_does_not_affect_mantle() {
        let v2_payload = serde_json::to_vec(&json!({
            "schema_version": 2,
            "network": "mainnet",
            "revision": 10,
            "bindings": [
                {
                    "provider": "anthropic",
                    "model": TEST_MODEL_A,
                    "endpoint": "mantle",
                    "api_format": "anthropic_messages",
                    "upstream_model": TEST_SELECTOR_A,
                    "response_model": TEST_RESPONSE_MODEL_A,
                    "region": "us-east-1",
                    "verify_regions": ["us-east-1"],
                    "revision": TEST_MODEL_REVISION_A,
                },
                {
                    "provider": "amazon",
                    "model": "runtime-model",
                    "endpoint": "runtime",
                    "api_format": "openai_chat",
                    "upstream_model": "arn:aws:bedrock:us-east-1:123456789012:custom-model/example",
                    "response_model": "runtime-model-echo",
                    "region": "us-east-1",
                    "verify_regions": ["us-east-1"],
                    "retention_modes": ["none"],
                    "revision": 1,
                },
            ],
        }))
        .expect("v2 snapshot");
        assert!(parse_bindings_v2(&v2_payload, "mainnet").is_err());

        let (state, upstream_calls) = test_state().await;
        *state.bindings.write().await = MantleBindingStore::default();
        let registry = MockBindingRegistry::start_with_v2_response(
            &test_bindings_payload(),
            false,
            StatusCode::OK,
            v2_payload,
        )
        .await;
        let state = registry.attach(state);

        let response = handle_request(
            State(AppState(state)),
            request_with_revision("/v1/messages", VALID_BODY, "7"),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(registry.calls(), 1);
        assert_eq!(registry.v2_calls(), 0);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn binding_cache_requires_monotonic_snapshots_and_bounded_freshness() {
        let now = Instant::now();
        let snapshot = test_bindings_payload();
        let mut cache = BindingCache::with_snapshot(snapshot.clone(), now);
        assert!(cache
            .current_binding(
                TEST_MODEL_A,
                TEST_MODEL_REVISION_A,
                now + BINDINGS_FRESHNESS_TTL
            )
            .into_result::<Reject>()
            .is_ok());
        assert_eq!(
            cache
                .current_binding(
                    TEST_MODEL_A,
                    TEST_MODEL_REVISION_A,
                    now + BINDINGS_FRESHNESS_TTL + Duration::from_millis(1),
                )
                .into_result::<Reject>(),
            Err(Reject::BindingsUnavailable)
        );

        let refreshed_at = (now + BINDINGS_FRESHNESS_TTL)
            .checked_sub(Duration::from_secs(1))
            .expect("test instant is safely in the future");
        cache
            .apply(snapshot.clone(), refreshed_at)
            .expect("same payload refresh");
        assert!(cache
            .current_binding(
                TEST_MODEL_A,
                TEST_MODEL_REVISION_A,
                refreshed_at + BINDINGS_FRESHNESS_TTL,
            )
            .into_result::<Reject>()
            .is_ok());

        let lower = BindingsSnapshot {
            revision: snapshot.revision - 1,
            ..snapshot.clone()
        };
        assert!(cache
            .apply(lower, refreshed_at + Duration::from_secs(1))
            .is_err());
        let changed_same_revision = BindingsSnapshot {
            bindings: BTreeMap::new(),
            ..snapshot.clone()
        };
        assert!(cache
            .apply(changed_same_revision, refreshed_at + Duration::from_secs(1))
            .is_err());
        assert!(
            cache
                .current_binding(
                    TEST_MODEL_A,
                    TEST_MODEL_REVISION_A,
                    refreshed_at + BINDINGS_FRESHNESS_TTL,
                )
                .into_result::<Reject>()
                .is_ok(),
            "rejected refreshes must leave the last successful binding usable through its TTL"
        );
        assert_eq!(
            cache
                .current_binding(
                    TEST_MODEL_A,
                    TEST_MODEL_REVISION_A,
                    refreshed_at + BINDINGS_FRESHNESS_TTL + Duration::from_millis(1),
                )
                .into_result::<Reject>(),
            Err(Reject::BindingsUnavailable),
            "raw cache validation leaves freshness to the snapshot store"
        );
    }

    #[test]
    fn binding_refresh_backoff_grows_caps_and_resets_after_success() {
        let expected = [3, 6, 12, 24, 35, 35, 35];
        for (consecutive_failures, seconds) in (1_u32..=7).zip(expected) {
            assert_eq!(
                next_delay(consecutive_failures, 0.0),
                Duration::from_secs(seconds),
            );
        }
        assert_eq!(
            next_delay(5, 1.0),
            Duration::from_secs(43) + Duration::from_millis(750),
        );
    }

    #[test]
    fn binding_rows_cannot_roll_back_change_in_place_or_return_after_revocation() {
        let now = Instant::now();
        let original = test_bindings_payload();
        let mut cache = BindingCache::with_snapshot(original.clone(), now);

        let rollback = BindingsSnapshot {
            revision: original.revision + 1,
            bindings: BTreeMap::from([(
                TEST_MODEL_A.to_owned(),
                ModelBinding {
                    revision: TEST_MODEL_REVISION_A - 1,
                    ..original.bindings[TEST_MODEL_A].clone()
                },
            )]),
            ..original.clone()
        };
        assert!(cache.apply(rollback, now + Duration::from_secs(1)).is_err());

        let equivocation = BindingsSnapshot {
            revision: original.revision + 1,
            bindings: BTreeMap::from([(
                TEST_MODEL_A.to_owned(),
                ModelBinding {
                    upstream_model: "anthropic.changed-without-row-revision".to_owned(),
                    ..original.bindings[TEST_MODEL_A].clone()
                },
            )]),
            ..original.clone()
        };
        assert!(cache
            .apply(equivocation, now + Duration::from_secs(1))
            .is_err());

        let revoked = BindingsSnapshot {
            revision: original.revision + 1,
            bindings: BTreeMap::new(),
            ..original.clone()
        };
        cache
            .apply(revoked, now + Duration::from_secs(1))
            .expect("advance snapshot to revoke row");
        let stale_readd = BindingsSnapshot {
            revision: original.revision + 2,
            ..original.clone()
        };
        assert!(cache
            .apply(stale_readd, now + Duration::from_secs(2))
            .is_err());

        let valid_readd = BindingsSnapshot {
            revision: original.revision + 2,
            bindings: BTreeMap::from([(
                TEST_MODEL_A.to_owned(),
                ModelBinding {
                    revision: TEST_MODEL_REVISION_A + 1,
                    ..original.bindings[TEST_MODEL_A].clone()
                },
            )]),
            ..original
        };
        cache
            .apply(valid_readd, now + Duration::from_secs(2))
            .expect("re-add row only with a higher row revision");
    }

    #[test]
    fn prepares_client_side_tool_workflows_and_inline_media_unchanged() {
        let value = json!({
            "model": TEST_MODEL_A,
            "max_tokens": 1024,
            "stream": true,
            "system": [{ "type": "text", "text": "follow the tool schema", "cache_control": { "type": "ephemeral", "ttl": "5m" } }],
            "tools": [{
                "name": "lookup_order",
                "description": "Read order data",
                "input_schema": { "type": "object", "properties": { "id": { "type": "string" } }, "required": ["id"] }
            }],
            "tool_choice": { "type": "auto" },
            "messages": [
                { "role": "user", "content": [{ "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": "aGVsbG8=" } }] },
                { "role": "assistant", "content": [{ "type": "tool_use", "id": "toolu_1", "name": "lookup_order", "input": { "id": "42" } }] },
                { "role": "user", "content": [{ "type": "tool_result", "tool_use_id": "toolu_1", "content": "order found" }] },
                { "role": "assistant", "content": [{ "type": "text", "text": "done" }] }
            ]
        });
        let bytes = serde_json::to_vec(&value).expect("json");
        let prepared = prepare_request_body(&bytes).expect("tool workflow");
        assert_eq!(Value::Object(prepared.fields), value);
        assert!(prepared.stream_response);
    }

    #[test]
    fn identity_mismatch_is_distinct_from_malformed_upstream() {
        let wrong = canonicalize_response_identity(
            br#"{"model":"different-model","usage":{"input_tokens":1,"output_tokens":1}}"#,
            TEST_RESPONSE_MODEL_A,
            TEST_MODEL_A,
        )
        .expect_err("wrong identity");
        let malformed =
            canonicalize_response_identity(b"not json", TEST_RESPONSE_MODEL_A, TEST_MODEL_A)
                .expect_err("malformed JSON");
        assert_ne!(
            wrong, malformed,
            "identity rejection must be diagnostically distinct"
        );
    }

    #[tokio::test]
    async fn diagnostics_preserve_content_free_public_errors() {
        for (failure, reason, status) in [
            (Reject::Upstream, "upstream_response_invalid", None),
            (Reject::UpstreamTransport, "upstream_transport_failed", None),
            (
                Reject::UpstreamHttp(503),
                "upstream_http_rejected",
                Some(503),
            ),
            (
                Reject::ModelIdentityMismatch,
                "model_identity_mismatch",
                None,
            ),
        ] {
            assert_eq!(failure.upstream_diagnostic(), Some((reason, status)));
            let response = failure.into_response(BedrockBindingEndpoint::Mantle);
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            let body = to_bytes(response.into_body(), 4096)
                .await
                .expect("error body");
            assert_eq!(
                body.as_ref(),
                br#"{"error":{"type":"api_error","message":"The upstream provider request failed"}}"#
            );
        }
        assert_eq!(Reject::InvalidBody.upstream_diagnostic(), None);
        let invalid_body = Reject::InvalidBody.into_response(BedrockBindingEndpoint::Mantle);
        assert_eq!(invalid_body.status(), StatusCode::BAD_REQUEST);
        let invalid_body = to_bytes(invalid_body.into_body(), 4096)
            .await
            .expect("invalid-body response");
        assert_eq!(
            invalid_body.as_ref(),
            br#"{"error":{"type":"invalid_request_error","message":"Messages request body is invalid"}}"#
        );
        assert_eq!(
            canonicalize_response_identity(
                br#"{"content":[]}"#,
                TEST_RESPONSE_MODEL_A,
                TEST_MODEL_A
            ),
            Err(Reject::Upstream)
        );
    }

    #[tokio::test]
    async fn interrupted_response_bodies_are_transport_failures() {
        let failed = || {
            stream::iter([Err::<Bytes, io::Error>(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "private transport details",
            ))])
        };
        let response = reqwest::Response::from(
            Response::builder()
                .status(200)
                .body(reqwest::Body::wrap_stream(failed()))
                .expect("HTTP response"),
        );
        assert_eq!(
            read_bounded_body(response, MAX_RESPONSE_BODY).await,
            Err(BoundedBodyError::Transport)
        );
        assert!(matches!(
            validate_stream_identity(failed().boxed(), TEST_RESPONSE_MODEL_A, TEST_MODEL_A).await,
            Err(Reject::UpstreamTransport)
        ));
    }

    #[tokio::test]
    async fn upstream_http_rejection_is_not_an_identity_mismatch() {
        let binding = test_bindings_payload().bindings[TEST_MODEL_A].clone();
        let upstream = reqwest::Response::from(
            Response::builder()
                .status(503)
                .body("private provider error details")
                .expect("HTTP response"),
        );
        let failure = finish_anthropic_response(
            upstream,
            ResponseIdentity {
                endpoint: binding.endpoint,
                response_model: &binding.response_model,
                canonical_model: &binding.model,
                revision: binding.revision,
            },
            false,
            None,
        )
        .await
        .expect_err("upstream rejection");
        assert_eq!(failure, Reject::UpstreamHttp(503));
    }

    struct Relayed {
        status: StatusCode,
        retry_after: Option<String>,
        error_type: String,
        body: String,
    }

    async fn relay_upstream_error(
        status: u16,
        headers: &[(&'static str, &'static str)],
        body: &'static str,
        streaming: bool,
    ) -> Relayed {
        relay_upstream_error_for(status, headers, body, streaming, None).await
    }

    async fn relay_upstream_error_for(
        status: u16,
        headers: &[(&'static str, &'static str)],
        body: &'static str,
        streaming: bool,
        anthropic_beta: Option<&'static str>,
    ) -> Relayed {
        let headers = headers.to_vec();
        let upstream_app = Router::new().route(
            "/anthropic/v1/messages",
            post(move || async move {
                let mut response = Response::builder()
                    .status(status)
                    .header(CONTENT_TYPE, "application/json");
                for (name, value) in headers {
                    response = response.header(name, value);
                }
                response.body(Body::from(body)).expect("upstream response")
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let upstream_task: JoinHandle<()> = tokio::spawn(async move {
            axum::serve(listener, upstream_app).await.expect("upstream");
        });
        let state = BedrockMantleState::for_test(
            &format!("http://{address}/anthropic/v1/messages"),
            "Bearer configured-only",
        );
        let request_body = if streaming {
            VALID_BODY.replace("\"max_tokens\"", "\"stream\":true,\"max_tokens\"")
        } else {
            VALID_BODY.to_owned()
        };
        let mut buyer_request = request("/v1/messages", &request_body);
        if let Some(beta) = anthropic_beta {
            buyer_request
                .headers_mut()
                .insert("anthropic-beta", HeaderValue::from_static(beta));
        }
        let response = handle_request(State(AppState(state)), buyer_request).await;
        upstream_task.abort();
        let status = response.status();
        let retry_after = response
            .headers()
            .get(RETRY_AFTER)
            .map(|value| value.to_str().expect("ASCII Retry-After").to_owned());
        let raw = to_bytes(response.into_body(), 4096)
            .await
            .expect("error body");
        let value: Value = serde_json::from_slice(&raw).expect("JSON error body");
        Relayed {
            status,
            retry_after,
            error_type: value["error"]["type"].as_str().expect("type").to_owned(),
            body: String::from_utf8(raw.to_vec()).expect("UTF-8 body"),
        }
    }

    #[tokio::test]
    async fn upstream_throttle_is_relayed_as_a_429_with_only_a_numeric_provider_hint() {
        for (headers, expected_hint, streaming) in [
            (&[("retry-after", "7")][..], Some("7"), false),
            (&[("retry-after", "7")][..], Some("7"), true),
            (&[][..], None, false),
            (
                &[("retry-after", "Wed, 21 Oct 2015 07:28:00 GMT")][..],
                None,
                false,
            ),
            (&[("retry-after", "-3")][..], None, false),
            (
                &[("x-amzn-errortype", "ThrottlingException")][..],
                None,
                false,
            ),
        ] {
            let relayed = relay_upstream_error(
                429,
                headers,
                r#"{"message":"Too many requests for account 123456789012"}"#,
                streaming,
            )
            .await;
            assert_eq!(relayed.status, StatusCode::TOO_MANY_REQUESTS, "{headers:?}");
            assert_eq!(relayed.retry_after.as_deref(), expected_hint, "{headers:?}");
            assert_eq!(relayed.error_type, "rate_limit_error");
            assert!(!relayed.body.contains("123456789012"));
        }
    }

    #[tokio::test]
    async fn upstream_credential_failures_keep_their_status_and_read_as_an_account_failure() {
        let aws_denial = r#"{"message":"User: arn:aws:iam::123456789012:user/miner is not authorized to perform: bedrock:InvokeModel"}"#;
        for (status, expected, error_type) in [
            (401, StatusCode::UNAUTHORIZED, "authentication_error"),
            (403, StatusCode::FORBIDDEN, "permission_error"),
        ] {
            let relayed = relay_upstream_error(status, &[], aws_denial, false).await;
            assert_eq!(relayed.status, expected);
            assert_eq!(relayed.error_type, error_type);
            assert!(relayed.body.contains("invalid_api_key"));
            assert!(!relayed.body.contains("arn:aws"));
            assert!(!relayed.body.contains("123456789012"));
            assert_eq!(relayed.retry_after, None);
        }
    }

    #[tokio::test]
    async fn upstream_request_errors_stay_buyer_errors_without_provider_text() {
        let too_long = r#"{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 250000 tokens > 200000 maximum"}}"#;
        let relayed = relay_upstream_error(400, &[], too_long, false).await;
        assert_eq!(relayed.status, StatusCode::BAD_REQUEST);
        assert_eq!(relayed.error_type, "invalid_request_error");
        assert!(relayed.body.contains("prompt is too long"));
        assert!(!relayed.body.contains("250000"));

        let invalid = r#"{"message":"messages.0.content: field required"}"#;
        let relayed = relay_upstream_error(400, &[], invalid, false).await;
        assert_eq!(relayed.status, StatusCode::BAD_REQUEST);
        assert_eq!(relayed.error_type, "invalid_request_error");
        assert!(!relayed.body.contains("prompt is too long"));
        assert!(!relayed.body.contains("field required"));

        let relayed = relay_upstream_error(413, &[], "{}", false).await;
        assert_eq!(relayed.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(relayed.error_type, "request_too_large");
    }

    #[tokio::test]
    async fn upstream_400_relays_only_the_adapter_written_classification() {
        let beta_body = r#"{"type":"error","error":{"type":"invalid_request_error","message":"Unexpected value(s) `inline-tools-2026-09-15` for the `anthropic-beta` header. Please consult our documentation at docs.anthropic.com or try again without the header."}}"#;
        for streaming in [false, true] {
            let relayed = relay_upstream_error_for(
                400,
                &[],
                beta_body,
                streaming,
                Some("interleaved-thinking-2025-05-14,inline-tools-2026-09-15"),
            )
            .await;
            assert_eq!(relayed.status, StatusCode::BAD_REQUEST);
            let value: Value = serde_json::from_str(&relayed.body).expect("JSON body");
            assert_eq!(
                value,
                json!({"error": {
                    "type": "invalid_request_error",
                    "message": "Unexpected value(s) `inline-tools-2026-09-15` for the beta header.",
                    "code": "upstream_beta_rejected",
                    "param": "inline-tools-2026-09-15",
                }})
            );
        }

        let unsent = relay_upstream_error_for(400, &[], beta_body, false, None).await;
        assert!(!unsent.body.contains("inline-tools"), "{}", unsent.body);
        assert!(unsent
            .body
            .contains("The upstream provider rejected the request as invalid"));

        let echo = r#"{"type":"error","error":{"type":"invalid_request_error","message":"messages.0.content.0.text: Input should be shorter, got 'PRIVATE_PROMPT_7f3a'"}}"#;
        let relayed = relay_upstream_error(400, &[], echo, false).await;
        assert!(
            !relayed.body.contains("PRIVATE_PROMPT_7f3a"),
            "{}",
            relayed.body
        );
        assert!(relayed.body.contains("/messages/0/content/0/text"));
    }

    #[tokio::test]
    async fn upstream_server_and_worker_side_failures_stay_502() {
        for status in [404, 408, 424, 500, 503, 529] {
            let relayed = relay_upstream_error(
                status,
                &[("retry-after", "7")],
                r#"{"message":"private provider details"}"#,
                false,
            )
            .await;
            assert_eq!(relayed.status, StatusCode::BAD_GATEWAY, "{status}");
            assert_eq!(relayed.error_type, "api_error");
            assert_eq!(relayed.retry_after, None, "{status}");
            assert!(!relayed.body.contains("private provider details"));
        }
    }

    #[tokio::test]
    async fn public_bodies_honour_the_gateway_drain_and_saturation_contract() {
        let credential = [Reject::UpstreamUnauthorized, Reject::UpstreamForbidden];
        let every_other = [
            Reject::Method,
            Reject::Path,
            Reject::Header,
            Reject::BodyTooLarge,
            Reject::InvalidBody,
            Reject::UnsupportedModel,
            Reject::BindingRevision,
            Reject::BindingsUnavailable,
            Reject::Upstream,
            Reject::UpstreamTransport,
            Reject::UpstreamHttp(503),
            Reject::UpstreamThrottled {
                retry_after_secs: Some(7),
            },
            Reject::UpstreamInvalidRequest(Box::new(MantleRejection::PromptTooLong.public(None))),
            Reject::UpstreamInvalidRequest(Box::new(MantleRejection::Unclassified.public(None))),
            Reject::UpstreamTooLarge,
            Reject::ModelIdentityMismatch,
        ];
        let body = |failure: Reject| async move {
            let raw = to_bytes(
                failure
                    .into_response(BedrockBindingEndpoint::Mantle)
                    .into_body(),
                4096,
            )
            .await
            .expect("error body");
            String::from_utf8(raw.to_vec()).expect("UTF-8 body")
        };
        for failure in credential {
            let text = body(failure.clone()).await;
            assert!(signals_drain(&text), "{failure:?}");
        }
        for failure in every_other {
            let text = body(failure.clone()).await;
            assert!(!signals_drain(&text), "{failure:?}");
            assert!(!text.contains("miner saturated"), "{failure:?}");
        }
    }

    fn assert_supplier_neutral(text: &str) {
        let lowercase = text.to_ascii_lowercase();
        for marker in SUPPLIER_NAMES {
            assert!(
                !lowercase.contains(marker),
                "buyer-visible text contains {marker:?}: {text:?}"
            );
        }
    }

    fn assert_reject_variant_is_covered(reject: &Reject) {
        match reject {
            Reject::Method
            | Reject::Path
            | Reject::Header
            | Reject::BodyTooLarge
            | Reject::InvalidBody
            | Reject::UnsupportedModel
            | Reject::BindingRevision
            | Reject::BindingsUnavailable
            | Reject::Upstream
            | Reject::UpstreamTransport
            | Reject::UpstreamTooLarge
            | Reject::ModelIdentityMismatch
            | Reject::UpstreamHttp(_)
            | Reject::UpstreamThrottled { .. }
            | Reject::UpstreamUnauthorized
            | Reject::UpstreamForbidden
            | Reject::UpstreamInvalidRequest(_) => {}
        }
    }

    fn assert_stream_end_variant_is_covered(end: StreamEnd) {
        match end {
            StreamEnd::ResponseBodyLimit
            | StreamEnd::DataAfterTerminal
            | StreamEnd::InvalidEvent
            | StreamEnd::FrameLimit
            | StreamEnd::MissingTerminal
            | StreamEnd::UpstreamInterrupted => {}
        }
    }

    fn assert_mantle_rejection_shape_is_covered(rejection: &MantleRejection) {
        match rejection {
            MantleRejection::PromptTooLong
            | MantleRejection::BetaValues(_)
            | MantleRejection::UnnamedBeta
            | MantleRejection::Unclassified => {}
            MantleRejection::Field { problem, .. } => match problem {
                FieldProblem::ExtraInput
                | FieldProblem::Required
                | FieldProblem::UnknownTag(_)
                | FieldProblem::Other => {}
            },
        }
    }

    fn classified_public_rejection(
        upstream_message: &str,
        forwarded_beta: Option<&str>,
    ) -> (MantleRejection, PublicRejection) {
        let body = json!({
            "error": {
                "type": "invalid_request_error",
                "message": upstream_message,
            }
        })
        .to_string();
        let rejection = MantleRejection::classify(body.as_bytes(), forwarded_beta);
        let upstream_type = mantle_rejection::error_type(body.as_bytes());
        let public = rejection.public(upstream_type.as_deref());
        (rejection, public)
    }

    fn expected_public_rejection(
        message: &str,
        code: Option<&'static str>,
        param: Option<&str>,
    ) -> PublicRejection {
        PublicRejection {
            error_type: "invalid_request_error",
            message: message.to_owned(),
            code,
            param: param.map(str::to_owned),
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the exhaustive buyer-output audit is clearest as one table-driven test"
    )]
    async fn every_public_rejection_and_stream_end_is_supplier_neutral() {
        let public_rejections = [
            classified_public_rejection(
                "insufficient_quota: Field required",
                None,
            ),
            classified_public_rejection("prompt is too long: 500 tokens", None),
            classified_public_rejection(
                "Unexpected value(s) `beta-a`, `beta-b` for the `anthropic-beta` header.",
                Some("beta-a,beta-b"),
            ),
            classified_public_rejection("invalid beta flag", None),
            classified_public_rejection(
                "context_management: Extra inputs are not permitted",
                None,
            ),
            classified_public_rejection("messages.0.content: Field required", None),
            classified_public_rejection(
                "tools.0: Input tag 'safe_tag' found using 'type' does not match any of the expected tags",
                None,
            ),
            classified_public_rejection(
                "thinking.type: Input should be 'enabled' or 'disabled'",
                None,
            ),
            classified_public_rejection("No recognized rejection shape", None),
        ];
        let expected = [
            expected_public_rejection(
                "The upstream provider rejected the request as invalid",
                None,
                None,
            ),
            expected_public_rejection(
                "The upstream provider rejected the request: prompt is too long",
                None,
                None,
            ),
            expected_public_rejection(
                "Unexpected value(s) `beta-a`, `beta-b` for the beta header.",
                Some("upstream_beta_rejected"),
                Some("beta-a,beta-b"),
            ),
            expected_public_rejection(
                "invalid beta flag",
                Some("upstream_beta_rejected"),
                None,
            ),
            expected_public_rejection(
                "context_management: Extra inputs are not permitted",
                Some("upstream_extra_input"),
                Some("/context_management"),
            ),
            expected_public_rejection(
                "messages.0.content: Field required",
                Some("upstream_field_required"),
                Some("/messages/0/content"),
            ),
            expected_public_rejection(
                "tools.0: Input tag 'safe_tag' found using 'type' does not match any of the expected tags",
                Some("upstream_unknown_tag"),
                Some("/tools/0"),
            ),
            expected_public_rejection(
                "thinking.type: the upstream provider rejected this field",
                Some("upstream_field_rejected"),
                Some("/thinking/type"),
            ),
            expected_public_rejection(
                "The upstream provider rejected the request as invalid",
                None,
                None,
            ),
        ];

        let mut rejects = vec![
            Reject::Method,
            Reject::Path,
            Reject::Header,
            Reject::BodyTooLarge,
            Reject::InvalidBody,
            Reject::UnsupportedModel,
            Reject::BindingRevision,
            Reject::BindingsUnavailable,
            Reject::Upstream,
            Reject::UpstreamTransport,
            Reject::UpstreamHttp(503),
            Reject::UpstreamThrottled {
                retry_after_secs: Some(7),
            },
            Reject::UpstreamUnauthorized,
            Reject::UpstreamForbidden,
            Reject::UpstreamTooLarge,
            Reject::ModelIdentityMismatch,
        ];

        for ((classified, public), expected) in public_rejections.into_iter().zip(expected) {
            assert_mantle_rejection_shape_is_covered(&classified);
            assert_eq!(public, expected);
            assert_supplier_neutral(&public.message);
            if let Some(code) = public.code {
                assert_supplier_neutral(code);
            }
            if let Some(param) = &public.param {
                assert_supplier_neutral(param);
            }
            rejects.push(Reject::UpstreamInvalidRequest(Box::new(public)));
        }

        for reject in rejects {
            assert_reject_variant_is_covered(&reject);
            let response = reject.into_response(BedrockBindingEndpoint::Mantle);
            let body = to_bytes(response.into_body(), 4096)
                .await
                .expect("error response body");
            let value: Value = serde_json::from_slice(&body).expect("JSON error response");
            let error = value.get("error").expect("error object");
            let message = error["message"].as_str().expect("error message");
            assert_supplier_neutral(message);
            if let Some(code) = error.get("code").and_then(Value::as_str) {
                assert_supplier_neutral(code);
            }
            if let Some(param) = error.get("param").and_then(Value::as_str) {
                assert_supplier_neutral(param);
            }
        }

        for (end, expected) in [
            (
                StreamEnd::ResponseBodyLimit,
                "invalid upstream event stream",
            ),
            (
                StreamEnd::DataAfterTerminal,
                "data follows terminal upstream event",
            ),
            (StreamEnd::InvalidEvent, "invalid upstream event stream"),
            (StreamEnd::FrameLimit, "oversized upstream event frame"),
            (
                StreamEnd::MissingTerminal,
                "upstream event stream ended without a terminal event",
            ),
            (
                StreamEnd::UpstreamInterrupted,
                "upstream stream interrupted",
            ),
        ] {
            assert_stream_end_variant_is_covered(end);
            let error = end.into_error(BedrockBindingEndpoint::Mantle);
            assert_eq!(error.to_string(), expected);
            assert_supplier_neutral(&error.to_string());
        }
    }

    #[test]
    fn messages_preserve_large_tool_arguments_on_the_wire() {
        let body = br#"{"model":"test-model-a-provider-echo","content":[{"type":"tool_use","name":"lookup","input":{"id":18446744073709551617}}],"usage":{"input_tokens":1,"output_tokens":1}}"#;
        let canonical = canonicalize_response_identity(body, TEST_RESPONSE_MODEL_A, TEST_MODEL_A)
            .expect("Messages response");
        let wire = std::str::from_utf8(&canonical).expect("JSON body");
        assert!(wire.contains("18446744073709551617"), "{wire}");
    }

    #[test]
    fn response_identity_is_checked_raw_then_canonicalized() {
        let correct = br#"{"id":"msg_1","type":"message","model":"test-model-a-provider-echo","content":[],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}"#;
        let canonical =
            canonicalize_response_identity(correct, TEST_RESPONSE_MODEL_A, TEST_MODEL_A)
                .expect("identity");
        let value: Value = serde_json::from_slice(&canonical).expect("canonical JSON");
        assert_eq!(value["model"], TEST_MODEL_A);
        let wrong = br#"{"model":"test-model-a-v2","usage":{"input_tokens":1,"output_tokens":1}}"#;
        assert_eq!(
            canonicalize_response_identity(wrong, TEST_RESPONSE_MODEL_A, TEST_MODEL_A),
            Err(Reject::ModelIdentityMismatch)
        );
        let duplicate = br#"{"model":"test-model-a-provider-echo","model":"test-model-a-v2"}"#;
        assert_eq!(
            canonicalize_response_identity(duplicate, TEST_RESPONSE_MODEL_A, TEST_MODEL_A),
            Err(Reject::Upstream)
        );
    }

    #[tokio::test]
    async fn messages_stream_preserves_numeric_fields_when_rewriting_the_model() {
        let start = concat!(
            "event: message_start\n",
            r#"data: {"type":"message_start","message":{"model":"raw","usage":{"input_tokens":1},"metadata":{"id":18446744073709551617}}}"#,
            "\n\n"
        );
        let (preamble, _) =
            validate_stream_identity(in_chunks(start.as_bytes(), 7), "raw", "canonical")
                .await
                .expect("valid message start");
        let wire = std::str::from_utf8(&preamble).expect("UTF-8");
        assert!(wire.contains(r#""model":"canonical""#));
        assert!(wire.contains("18446744073709551617"), "{wire}");
    }

    #[tokio::test]
    async fn rewritten_message_start_keeps_usage_on_one_sse_data_line() {
        let start = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"raw\",",
            "\"usage\":{\r\"input_tokens\":3},\"id\":\"a\\rb\"}}\n\n"
        );
        let (preamble, _) =
            validate_stream_identity(in_chunks(start.as_bytes(), 7), "raw", "canonical")
                .await
                .expect("message start");
        let wire = std::str::from_utf8(&preamble).expect("UTF-8");
        let data = wire
            .split(['\r', '\n'])
            .find_map(|line| line.strip_prefix("data: "))
            .expect("SSE data line");
        let event: Value = serde_json::from_str(data).expect("complete event on the data line");
        assert_eq!(event["message"]["usage"]["input_tokens"], 3);
        assert_eq!(event["message"]["id"], "a\rb");
    }

    #[tokio::test]
    async fn stream_is_not_released_before_the_identity_event() {
        let wrong = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a-v2\",\"usage\":{\"input_tokens\":1}}}\n\n";
        let chunks = stream::iter([Ok(Bytes::copy_from_slice(wrong))]).boxed();
        assert!(matches!(
            validate_stream_identity(chunks, TEST_RESPONSE_MODEL_A, TEST_MODEL_A).await,
            Err(Reject::ModelIdentityMismatch)
        ));
        let duplicate = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a-provider-echo\",\"model\":\"test-model-a-v2\"}}\n\n";
        let chunks = stream::iter([Ok(Bytes::copy_from_slice(duplicate))]).boxed();
        assert!(
            validate_stream_identity(chunks, TEST_RESPONSE_MODEL_A, TEST_MODEL_A)
                .await
                .is_err()
        );
        let correct = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a-provider-echo\",\"usage\":{\"input_tokens\":1}}}\n\n";
        let chunks = stream::iter([Ok(Bytes::copy_from_slice(correct))]).boxed();
        let (preamble, mut rest) =
            validate_stream_identity(chunks, TEST_RESPONSE_MODEL_A, TEST_MODEL_A)
                .await
                .expect("stream identity");
        let canonical = std::str::from_utf8(&preamble).expect("UTF-8 preamble");
        assert!(canonical.contains(TEST_MODEL_A));
        assert!(!canonical.contains(TEST_RESPONSE_MODEL_A));
        assert!(rest.next().await.is_none());

        let future_events = concat!(
            "event: future_event\ndata: {\"type\":\"future_event\",\"extra\":true}\n\n",
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a-provider-echo\",\"usage\":{\"input_tokens\":1},\"future_field\":true}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"future_content_block\",\"future_field\":true}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"future_delta\",\"future_field\":true}}\n\n",
            "event: future_event\ndata: {\"type\":\"future_event\",\"extra\":true}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1}}\n\n",
            "event: future_event\ndata: {\"type\":\"future_event\",\"extra\":true}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        let (preamble, rest) = validate_stream_identity(
            in_chunks(future_events.as_bytes(), 9),
            TEST_RESPONSE_MODEL_A,
            TEST_MODEL_A,
        )
        .await
        .expect("unknown events pass after the raw model identity is verified");
        let chunks = stream::once(async move { Ok::<Bytes, io::Error>(preamble) })
            .chain(rest)
            .boxed();
        let collected = guard_stream(chunks).collect::<Vec<_>>().await;
        let mut forwarded = Vec::new();
        for chunk in collected {
            forwarded.extend_from_slice(chunk.expect("valid future event stream").as_ref());
        }
        let forwarded = String::from_utf8(forwarded).expect("UTF-8 stream");
        assert!(forwarded.contains("event: future_event\n"));
        assert!(forwarded.contains("\"future_field\":true"));
        assert!(forwarded.contains("future_content_block"));
        assert!(forwarded.contains("future_delta"));
        assert!(forwarded.contains(TEST_MODEL_A));
        assert!(!forwarded.contains(TEST_RESPONSE_MODEL_A));
    }

    #[tokio::test(start_paused = true)]
    async fn stream_identity_rejects_known_events_before_start_without_waiting() {
        for event in [
            "error",
            "message_stop",
            "content_block_start",
            "content_block_delta",
            "content_block_stop",
            "message_delta",
        ] {
            let frame = format!("event: {event}\ndata: {{\"type\":\"{event}\"}}\n\n");
            let source = stream::iter([Ok(Bytes::from(frame))])
                .chain(stream::pending())
                .boxed();
            let result = tokio::time::timeout(
                Duration::from_secs(1),
                validate_stream_identity(source, TEST_RESPONSE_MODEL_A, TEST_MODEL_A),
            )
            .await;
            assert!(matches!(result, Ok(Err(Reject::Upstream))), "{event}");
        }
    }

    #[tokio::test]
    async fn stream_identity_rejects_malformed_preamble_before_valid_start() {
        let start = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a-provider-echo\",\"usage\":{\"input_tokens\":1}}}\n\n";
        for frame in [
            "event: future_event\ndata: not-json\n\n",
            "event: future_event\ndata: {\"type\":\"other_event\"}\n\n",
            "event: future_event\ndata: {\"type\":\"future_event\",\"type\":\"future_event\"}\n\n",
            "event: future_event\n\n",
            "event: message_start\ndata:\n\n",
            "data:\n\n",
        ] {
            let source = stream::iter([
                Ok(Bytes::copy_from_slice(frame.as_bytes())),
                Ok(Bytes::from_static(start)),
            ])
            .boxed();
            assert!(
                matches!(
                    validate_stream_identity(source, TEST_RESPONSE_MODEL_A, TEST_MODEL_A).await,
                    Err(Reject::Upstream)
                ),
                "{frame}"
            );
        }
    }

    #[tokio::test]
    async fn guarded_stream_requires_a_terminal_event_and_preserves_valid_bytes() {
        let valid = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a\",\"usage\":{\"input_tokens\":1}}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        let chunks = stream::iter([Ok(Bytes::from_static(valid.as_bytes()))]).boxed();
        let collected = guard_stream(chunks).collect::<Vec<_>>().await;
        assert_eq!(collected.len(), 2);
        assert!(collected.iter().all(Result::is_ok));
        let collected_body = collected
            .into_iter()
            .flat_map(|chunk| chunk.expect("valid stream chunk").to_vec())
            .collect::<Vec<_>>();
        assert_eq!(collected_body.as_slice(), valid.as_bytes());

        let unterminated = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a\",\"usage\":{\"input_tokens\":1}}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1}}\n\n"
        );
        let chunks = stream::iter([Ok(Bytes::from_static(unterminated.as_bytes()))]).boxed();
        let collected = guard_stream(chunks).collect::<Vec<_>>().await;
        assert_eq!(collected.len(), 2);
        assert!(collected[0].is_ok());
        assert_eq!(
            collected[1]
                .as_ref()
                .expect_err("missing terminal must fail")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    fn signature_delta_frame(signature_bytes: usize) -> Vec<u8> {
        let mut frame = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"".to_vec();
        frame.resize(frame.len() + signature_bytes, b'A');
        frame.extend_from_slice(b"\"}}\n\n");
        frame
    }

    fn stream_with_frame(frame: &[u8]) -> Vec<u8> {
        let mut body = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a\",\"usage\":{\"input_tokens\":1}}}\n\n".to_vec();
        body.extend_from_slice(frame);
        body.extend_from_slice(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1}}\n\n");
        body.extend_from_slice(b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
        body
    }

    fn in_chunks(body: &[u8], chunk_bytes: usize) -> BoxBodyStream {
        let chunks: Vec<Result<Bytes, io::Error>> = body
            .chunks(chunk_bytes)
            .map(|chunk| Ok(Bytes::copy_from_slice(chunk)))
            .collect();
        stream::iter(chunks).boxed()
    }

    #[tokio::test]
    async fn guarded_stream_passes_a_signature_frame_larger_than_the_preamble_bound() {
        // A long thinking block ends in one signature frame; at 32k thinking
        // tokens it is about 75 KB, so it arrives split across many reads.
        let body = stream_with_frame(&signature_delta_frame(MAX_STREAM_PREAMBLE + 32 * 1024));
        let collected = guard_stream(in_chunks(&body, 8 * 1024))
            .collect::<Vec<_>>()
            .await;
        let mut forwarded = Vec::new();
        for chunk in collected {
            forwarded.extend_from_slice(&chunk.expect("large frame must pass"));
        }
        assert_eq!(forwarded, body);
    }

    #[tokio::test]
    async fn guarded_stream_finds_lf_and_crlf_separators_across_chunk_boundaries() {
        let body = concat!(
            "event: message_start\r\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a\",\"usage\":{\"input_tokens\":1}}}\r\n\r\n",
            "event: ping\ndata: {\"type\":\"ping\"}\n\n",
            "event: content_block_delta\r\ndata: {\"type\":\"content_block_delta\"}\r\n\r\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        )
        .as_bytes();
        for chunk_bytes in 1..=7 {
            let mut forwarded = Vec::new();
            for chunk in guard_stream(in_chunks(body, chunk_bytes))
                .collect::<Vec<_>>()
                .await
            {
                forwarded.extend_from_slice(&chunk.expect("valid stream must pass"));
            }
            assert_eq!(forwarded, body, "chunk size {chunk_bytes}");
        }
    }

    /// A signature frame whose event bytes, separator excluded, are `length`.
    fn frame_of_length(length: usize) -> Vec<u8> {
        let overhead = signature_delta_frame(0).len() - b"\n\n".len();
        let frame = signature_delta_frame(length - overhead);
        assert_eq!(frame.len() - 2, length);
        frame
    }

    async fn guard_result(body: &[u8], chunk_bytes: usize) -> Result<Vec<u8>, io::Error> {
        let mut forwarded = Vec::new();
        for chunk in guard_stream(in_chunks(body, chunk_bytes))
            .collect::<Vec<_>>()
            .await
        {
            forwarded.extend_from_slice(&chunk?);
        }
        Ok(forwarded)
    }

    #[tokio::test]
    async fn guarded_stream_applies_the_frame_bound_to_complete_frames() {
        let over = stream_with_frame(&frame_of_length(MAX_STREAM_FRAME + 1));
        for chunk_bytes in [over.len(), 8 * 1024] {
            let error = guard_result(&over, chunk_bytes)
                .await
                .expect_err("a frame over the bound must fail");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{chunk_bytes}");
            assert_eq!(
                error.to_string(),
                "oversized upstream event frame",
                "{chunk_bytes}"
            );
        }
        let at_bound = stream_with_frame(&frame_of_length(MAX_STREAM_FRAME));
        assert_eq!(
            guard_result(&at_bound, at_bound.len())
                .await
                .expect("a frame at the bound must pass"),
            at_bound
        );
    }

    #[tokio::test]
    async fn messages_frame_limit_excludes_preceding_blank_lines() {
        let frame = frame_of_length(MAX_STREAM_FRAME);
        for blank in [b"\n".as_slice(), b"\r\n"] {
            let body = stream_with_frame(&[blank, &frame].concat());
            for size in [body.len(), 8192] {
                let forwarded = guard_result(&body, size).await.expect("frame at the limit");
                assert!(forwarded == body);
            }
        }
    }

    #[tokio::test]
    async fn guarded_stream_counts_only_event_bytes_at_a_split_separator() {
        let mut frame = frame_of_length(MAX_STREAM_FRAME);
        frame.truncate(MAX_STREAM_FRAME);
        for separator in [b"\n\n".as_slice(), b"\n\r\n", b"\r\n\n", b"\r\n\r\n"] {
            let body = stream_with_frame(&[frame.as_slice(), separator].concat());
            let frame_start = body
                .windows(2)
                .position(|window| window == b"\n\n")
                .expect("message_start separator")
                + 2;
            for prefix in 0..separator.len() {
                let split = frame_start + MAX_STREAM_FRAME + prefix;
                let forwarded = guard_result(&body, split)
                    .await
                    .expect("separator bytes are outside the frame");
                assert!(forwarded == body, "separator {separator:?}, split {prefix}");
            }
        }
    }

    #[test]
    fn guarded_stream_rejects_an_oversized_partial_frame_before_its_separator() {
        let frame = frame_of_length(MAX_STREAM_FRAME + 1);
        let mut state = MessageStream::default();
        assert_eq!(
            state.accept(&frame[..=MAX_STREAM_FRAME]),
            Err(StreamEnd::FrameLimit)
        );
    }

    fn padded_ping(frame_bytes: usize) -> Vec<u8> {
        let mut frame = b"event: ping\ndata: {\"type\":\"ping\",\"pad\":\"".to_vec();
        let closing = b"\"}\n\n";
        frame.resize(frame_bytes - closing.len(), b'A');
        frame.extend_from_slice(closing);
        frame
    }

    /// A valid stream of exactly `total` bytes, padded with ping frames.
    fn stream_of_length(total: usize) -> Vec<u8> {
        let mut padding = Vec::new();
        let mut remaining = total - stream_with_frame(&[]).len();
        while remaining > 0 {
            let frame = remaining.min(1024 * 1024);
            let frame = if remaining - frame < 64 {
                remaining
            } else {
                frame
            };
            padding.extend(padded_ping(frame));
            remaining -= frame;
        }
        stream_with_frame(&padding)
    }

    #[tokio::test]
    async fn guarded_stream_holds_exactly_the_response_body_bound() {
        for (total, passes) in [(MAX_RESPONSE_BODY, true), (MAX_RESPONSE_BODY + 1, false)] {
            let body = stream_of_length(total);
            assert_eq!(body.len(), total);
            let collected = guard_stream(in_chunks(&body, 1024 * 1024))
                .collect::<Vec<_>>()
                .await;
            assert_eq!(collected.iter().all(Result::is_ok), passes, "{total} bytes");
        }
    }

    #[tokio::test]
    async fn split_error_event_reaches_the_client_as_a_typed_terminal() {
        let start = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n\n";
        let error = b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"request failed\"}}\n\n";
        let body = [start.as_slice(), error.as_slice()].concat();
        let mut events = guard_stream(in_chunks(&body, 3));
        assert_eq!(
            events.next().await.expect("start").expect("valid").as_ref(),
            start
        );
        assert_eq!(
            events
                .next()
                .await
                .expect("error event")
                .expect("typed terminal")
                .as_ref(),
            error
        );
        assert!(events.next().await.is_none());
    }

    #[tokio::test]
    async fn mid_stream_anthropic_error_reaches_client_as_typed_terminal() {
        let start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a-provider-echo\",\"usage\":{\"input_tokens\":1}}}\n\n";
        let error = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"request failed\"}}\n\n";
        let chunks = vec![Bytes::from(start.to_owned()), Bytes::from(error.to_owned())];
        let upstream_app = Router::new().route(
            "/anthropic/v1/messages",
            post(move || {
                let chunks = chunks
                    .clone()
                    .into_iter()
                    .map(Ok::<_, io::Error>)
                    .collect::<Vec<_>>();
                async move {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/event-stream")
                        .body(Body::from_stream(stream::iter(chunks)))
                        .expect("stream response")
                }
            }),
        );
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let upstream_addr = upstream_listener.local_addr().expect("address");
        let upstream_task = tokio::spawn(async move {
            axum::serve(upstream_listener, upstream_app)
                .await
                .expect("upstream");
        });
        let state = BedrockMantleState::for_test(
            &format!("http://{upstream_addr}/anthropic/v1/messages"),
            "Bearer configured-only",
        );
        let body = VALID_BODY.replace("\"max_tokens\":32", "\"max_tokens\":32,\"stream\":true");

        let response = handle_request(State(AppState(state)), request("/v1/messages", &body)).await;

        assert_eq!(response.status(), StatusCode::OK);
        let response_body = to_bytes(response.into_body(), MAX_RESPONSE_BODY)
            .await
            .expect("stream body");
        let text = std::str::from_utf8(&response_body).expect("UTF-8 stream");
        assert!(text.contains("event: error\n"));
        assert!(text.contains("\"type\":\"error\""));
        assert!(text.ends_with(error));
        upstream_task.abort();
    }

    #[tokio::test]
    async fn messages_error_with_output_counts_cannot_complete_a_stream() {
        let body = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1},\"error\":{\"message\":\"private diagnostic\"}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        for size in [3, body.len()] {
            let events = guard_stream(in_chunks(body.as_bytes(), size))
                .collect::<Vec<_>>()
                .await;
            assert!(matches!(events.last(), Some(Err(_))));
            for frame in events.iter().flatten() {
                assert!(!String::from_utf8_lossy(frame).contains("private diagnostic"));
            }
        }
    }

    #[tokio::test]
    async fn messages_require_output_usage_on_one_json_data_line() {
        let start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n\n";
        let stop = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        for data in [
            "\u{a0}{\"type\":\"message_delta\",\"usage\":{\"output_tokens\":2}}",
            "{\"type\":\"message_delta\",\"usage\":{\r\"output_tokens\":2}}",
        ] {
            let body = format!("{start}event: message_delta\ndata: {data}\n\n{stop}");
            for size in [1, body.len()] {
                let events = guard_stream(in_chunks(body.as_bytes(), size))
                    .collect::<Vec<_>>()
                    .await;
                assert!(matches!(events.last(), Some(Err(_))), "{data:?}");
                assert!(events.iter().flatten().all(|bytes| bytes == start));
            }
        }
        // A CR after the complete data line only adds a blank line.
        let body = format!(
            "{start}event: message_delta\ndata: {{\"type\":\"message_delta\",\"usage\":{{\"output_tokens\":2}}}}\r\r\n\n{stop}"
        );
        for size in [1, body.len()] {
            let forwarded = guard_result(body.as_bytes(), size)
                .await
                .expect("complete usage");
            assert_eq!(forwarded, body.as_bytes());
        }
    }

    #[tokio::test]
    async fn escaped_message_delta_usage_key_is_forwarded_unchanged() {
        let body = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n\n",
            "event: message_delta\r\ndata: {\"type\":\"message_delta\",\"us\\u0061ge\":{\"output_tokens\":2}}\r\n\r\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        for size in [1, body.len()] {
            let bytes = guard_result(body.as_bytes(), size)
                .await
                .expect("valid events");
            let text = std::str::from_utf8(&bytes).expect("UTF-8");
            assert!(text.contains("us\\u0061ge"));
            assert!(text.ends_with("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"));
        }
    }

    #[tokio::test]
    async fn messages_accepts_mixed_line_endings_within_event_boundaries() {
        let body = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"raw\",\"usage\":{\"input_tokens\":1}}}\n\r\n",
            "event: message_delta\r\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1}}\n\r\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\r\n\n"
        );
        for size in [1, body.len()] {
            let (first, rest) =
                validate_stream_identity(in_chunks(body.as_bytes(), size), "raw", "canonical")
                    .await
                    .expect("message start");
            let source = stream::once(async move { Ok(first) }).chain(rest).boxed();
            let forwarded = guard_stream(source)
                .collect::<Vec<_>>()
                .await
                .into_iter()
                .flat_map(|chunk| chunk.expect("valid stream"))
                .collect::<Vec<_>>();
            let text = std::str::from_utf8(&forwarded).expect("SSE");
            assert!(text.contains("\"model\":\"canonical\""));
            assert!(text.ends_with(body.split_once("\n\r\n").expect("start boundary").1));
        }
    }

    #[tokio::test]
    async fn messages_cr_boundary_preserves_complete_usage_before_a_comment() {
        let delta = r#"data: {"type":"message_delta","usage":{"output_tokens":2}}"#;
        let event = "event: message_delta";
        for fields in [format!("{event}\n{delta}"), format!("{delta}\n{event}")] {
            let body = format!(
                "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"usage\":{{\"input_tokens\":1}}}}}}\n\n\
                 {fields}\r\r\n: keepalive\n\nevent: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
            );
            for size in [1, body.len()] {
                let bytes = guard_result(body.as_bytes(), size)
                    .await
                    .expect("complete usage");
                assert_eq!(bytes, body.as_bytes());
            }
        }
    }

    #[tokio::test]
    async fn messages_cr_boundary_cannot_join_separate_events_into_a_start() {
        let message = r#""message":{"model":"raw","usage":{"input_tokens":1}}"#;
        for body in [
            format!("data: {{\"type\":\"message_start\",{message}}}\r\r\nevent: message_start\n\n"),
            format!("event: message_start\ndata: {{\"type\":\"message_start\",\r\r{message}}}\n\n"),
        ] {
            for size in [1, body.len()] {
                assert!(
                    matches!(
                        validate_stream_identity(
                            in_chunks(body.as_bytes(), size),
                            "raw",
                            "canonical"
                        )
                        .await,
                        Err(Reject::Upstream)
                    ),
                    "{body:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn messages_accept_cr_separated_sse_comments() {
        for comments in [
            ": first\r: second\n\n",
            ": first\r\r: second\n\n",
            "event: ping\r\r\n: keepalive\n\n",
            "event: ping\n: first\r\r: second\n\n",
        ] {
            let body = stream_with_frame(comments.as_bytes());
            for size in [1, body.len()] {
                assert_eq!(guard_result(&body, size).await.expect("comments"), body);
            }
        }
        let split = b"event: ping\n: first\r\r: second\ndata: {\"type\":\"ping\"}\n\n";
        assert!(guard_result(&stream_with_frame(split), 1).await.is_err());
    }

    #[tokio::test]
    async fn messages_accept_ping_fields_after_cr_terminated_comments() {
        for ping in [
            "event: ping\n: keepalive\rdata: {\"type\":\"ping\"}\n\n",
            ": keepalive\revent: ping\rdata: {\"type\":\"ping\"}\r\n\r\n",
        ] {
            let body = stream_with_frame(ping.as_bytes());
            for size in [1, body.len()] {
                assert_eq!(guard_result(&body, size).await.expect("valid ping"), body);
            }
        }
        for invalid in [
            "event: ping\n: keepalive\rdata: {\"type\":\"error\"}\n\n",
            "event: ping\n: keepalive\r\rdata: {\"type\":\"ping\"}\n\n",
            "event: ping\n: keepalive\rdata: {\"type\":\"ping\"}\ndata: {}\n\n",
            "event: message_delta\n: keepalive\rdata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1}}\n\n",
        ] {
            assert!(guard_result(&stream_with_frame(invalid.as_bytes()), 1)
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn messages_preserve_optional_sse_fields_after_a_cr_comment() {
        for frame in [
            ": keepalive\rid: 42\rretry: 1000\n\n",
            ": keepalive\revent: future_event\rdata: {\"type\":\"future_event\"}\n\n",
        ] {
            let body = stream_with_frame(frame.as_bytes());
            for size in [1, body.len()] {
                assert_eq!(guard_result(&body, size).await.expect(frame), body);
            }
        }
        for invalid in [
            ": keepalive\revent: future_event\rdata: {\"type\":\"error\"}",
            ": keepalive\rid: 42\revent: error\rdata: {\"type\":\"error\"}",
            ": keepalive\revent: message_delta\rdata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":2}}",
            ": keepalive\revent: message_stop\rdata: {\"type\":\"message_stop\"}",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\r\r\n: keepalive\revent: ping",
        ] {
            assert!(parse_stream_event(invalid.as_bytes()).is_err(), "{invalid:?}");
        }
    }

    #[tokio::test]
    async fn messages_preserve_extension_fields_after_a_cr_comment() {
        let metadata = ": keepalive\rx-sequence: 42\rheartbeat";
        let body = format!(
            "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"usage\":{{\"input_tokens\":1}}}}}}\n\n\
             {metadata}\n\nevent: message_delta\n{metadata}\ndata: {{\"type\":\"message_delta\",\"usage\":{{\"output_tokens\":2}}}}\n\n\
             event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
        );
        for size in [1, body.len()] {
            let bytes = guard_result(body.as_bytes(), size)
                .await
                .expect("valid usage");
            assert_eq!(bytes, body.as_bytes());
        }
        for field in ["event", "data", "event: error\rdata: {\"type\":\"error\"}"] {
            let frame = format!("{metadata}\r{field}");
            assert!(parse_stream_event(frame.as_bytes()).is_err(), "{frame:?}");
        }
    }

    #[tokio::test]
    async fn messages_keep_cr_delimited_pings_separate_from_usage() {
        let ping = ": keepalive\revent: ping\rdata: {\"type\":\"ping\"}";
        let delta = "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":2}}";
        for frame in [
            format!("{ping}\r\r\n{delta}"),
            format!("{delta}\r\r\n{ping}"),
            format!("{ping}\r\r{ping}\r\r\n{delta}"),
        ] {
            let body = format!(
                "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"usage\":{{\"input_tokens\":1}}}}}}\n\n\
                 {frame}\n\nevent: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
            );
            for size in [1, body.len()] {
                let bytes = guard_result(body.as_bytes(), size)
                    .await
                    .expect("valid usage");
                assert_eq!(bytes, body.as_bytes());
                let invalid = body.replace(r#""type":"ping""#, r#""type":"error""#);
                assert!(guard_result(invalid.as_bytes(), size).await.is_err());
            }
        }
    }

    #[tokio::test]
    async fn message_start_rewrite_cannot_discard_an_earlier_error() {
        let body = concat!(
            ": comment\revent: error\rdata: {\"type\":\"error\"}\r\r\n",
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"raw\",\"usage\":{\"input_tokens\":1}}}\n\n"
        );
        for size in [1, body.len()] {
            assert!(matches!(
                validate_stream_identity(in_chunks(body.as_bytes(), size), "raw", "canonical")
                    .await,
                Err(Reject::Upstream)
            ));
        }
    }

    #[tokio::test]
    async fn messages_match_the_dispatched_event_name() {
        let start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n\n";
        let delta = "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":2}}\n\n";
        for space in ["", " ", "  ", "\t", "\u{a0}"] {
            let body = format!(
                "{start}{delta}event:{space}message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
            );
            for size in [1, body.len()] {
                assert_eq!(
                    guard_result(body.as_bytes(), size).await.is_ok(),
                    matches!(space, "" | " "),
                    "event prefix {space:?}, chunk size {size}"
                );
            }
        }
    }

    #[tokio::test]
    async fn nullable_delta_input_keeps_the_previous_count() {
        let start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n\n";
        let first = "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}\n\n";
        let stop = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        for (input, output, valid) in [
            ("null", "2", true),
            ("-1", "2", false),
            ("\"3\"", "2", false),
            ("3", "null", false),
        ] {
            let body = format!(
                "{start}{first}event: message_delta\ndata: {{\"type\":\"message_delta\",\"usage\":{{\"input_tokens\":{input},\"output_tokens\":{output}}}}}\n\n{stop}"
            );
            for size in [1, body.len()] {
                let result = guard_result(body.as_bytes(), size).await;
                assert_eq!(
                    result.is_ok(),
                    valid,
                    "{input}, {output}, chunk size {size}"
                );
                if let Ok(bytes) = result {
                    assert_eq!(bytes, body.as_bytes());
                }
            }
        }
        let lower = format!(
            "{start}{first}event: message_delta\ndata: {{\"type\":\"message_delta\",\"usage\":{{\"input_tokens\":null,\"output_tokens\":2}}}}\n\nevent: message_delta\ndata: {{\"type\":\"message_delta\",\"usage\":{{\"input_tokens\":2,\"output_tokens\":3}}}}\n\n{stop}"
        );
        assert!(guard_result(lower.as_bytes(), 1).await.is_err());
    }

    #[tokio::test]
    async fn messages_input_counts_are_cumulative_between_message_deltas() {
        use std::fmt::Write as _;

        let start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":4}}}\n\n";
        let stop = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        for (inputs, valid) in [
            (vec![Some(3)], true),
            (vec![Some(3), Some(2)], false),
            (vec![Some(3), Some(4)], true),
            (vec![Some(6), None, Some(5)], false),
            (vec![Some(4), None, Some(6)], true),
            (vec![None], true),
        ] {
            let mut body = start.to_owned();
            for (index, input) in inputs.iter().enumerate() {
                let mut usage = serde_json::json!({"output_tokens": index + 1});
                if let Some(count) = input {
                    usage["input_tokens"] = serde_json::json!(count);
                }
                let data = serde_json::json!({"type":"message_delta", "usage":usage});
                write!(body, "event: message_delta\ndata: {data}\n\n").expect("write delta");
            }
            body.push_str(stop);
            for size in [1, body.len()] {
                let result = guard_result(body.as_bytes(), size).await;
                assert_eq!(result.is_ok(), valid, "{inputs:?}, chunk size {size}");
            }
        }
    }

    #[tokio::test]
    async fn messages_allow_empty_lines_after_message_stop() {
        let valid = stream_with_frame(&[]);
        for tail in [b"\n".as_slice(), b"\r\n\n", b"\n\r\n\r\n"] {
            let body = [valid.as_slice(), tail].concat();
            for size in [1, body.len()] {
                let result = guard_result(&body, size).await.expect("empty SSE lines");
                assert_eq!(result, valid);
                let extra = [
                    body.as_slice(),
                    b"event: ping\ndata: {\"type\":\"ping\"}\n\n",
                ]
                .concat();
                assert!(guard_result(&extra, size).await.is_err());
            }
        }
    }

    #[tokio::test]
    async fn messages_output_counts_are_cumulative_between_message_deltas() {
        use std::fmt::Write as _;

        let start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":2}}}\n\n";
        let stop = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        for (outputs, valid) in [
            (vec![1], true),
            (vec![1, 0], false),
            (vec![1, 1], true),
            (vec![2, 3], true),
        ] {
            let mut body = start.to_owned();
            for output in &outputs {
                write!(
                    body,
                    "event: message_delta\ndata: {{\"type\":\"message_delta\",\"usage\":{{\"output_tokens\":{output}}}}}\n\n"
                )
                .expect("write delta");
            }
            body.push_str(stop);
            for size in [1, body.len()] {
                assert_eq!(
                    guard_result(body.as_bytes(), size).await.is_ok(),
                    valid,
                    "{outputs:?}"
                );
            }
        }
        let body = format!("{start}{stop}");
        assert!(guard_result(body.as_bytes(), 1).await.is_err());
    }

    #[tokio::test]
    async fn guarded_stream_enforces_event_order() {
        let start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a\",\"usage\":{\"input_tokens\":1}}}\n\n";
        let delta = "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1}}\n\n";
        let lower_delta = "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":0}}\n\n";
        let stop = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        let content = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\"}\n\n";
        for (body, valid) in [
            (format!("{start}{delta}{stop}"), true),
            (format!("{start}{stop}"), false),
            (format!("{start}{delta}{content}{stop}"), false),
            (format!("{start}{delta}{content}{delta}{stop}"), true),
            (format!("{start}{delta}{lower_delta}{stop}"), false),
            (format!("{start}{start}{stop}"), false),
            (format!("{delta}{start}{stop}"), false),
            (stop.to_owned(), false),
        ] {
            let chunks = stream::iter([Ok(Bytes::from(body.clone()))]).boxed();
            let collected = guard_stream(chunks).collect::<Vec<_>>().await;
            assert_eq!(collected.iter().all(Result::is_ok), valid, "{body}");
        }
        let after_stop = stream::iter([
            Ok(Bytes::from(format!("{start}{delta}{stop}"))),
            Ok(Bytes::new()),
        ])
        .boxed();
        assert!(guard_stream(after_stop)
            .collect::<Vec<_>>()
            .await
            .iter()
            .all(Result::is_ok));
    }

    #[tokio::test]
    async fn guarded_stream_finishes_without_polling_past_eof() {
        let body = stream_with_frame(&[]);
        let source = stream::unfold(Some(Bytes::from(body.clone())), |chunk| async {
            chunk.map(|bytes| (Ok(bytes), None))
        });
        let mut guarded = guard_stream(source.boxed());
        let mut forwarded = Vec::new();
        while let Some(chunk) = guarded.next().await {
            forwarded.extend_from_slice(&chunk.expect("valid stream"));
        }
        assert_eq!(forwarded, body);
    }

    #[tokio::test]
    async fn guarded_stream_holds_message_stop_until_clean_eof() {
        let start = Bytes::from(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n\n",
        );
        let delta = Bytes::from(
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1}}\n\n",
        );
        let stop = Bytes::from("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
        let content = Bytes::from("trailing data");

        for tail in [
            Ok(content),
            Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "upstream interrupted",
            )),
        ] {
            let events = guard_stream(
                stream::iter([Ok(start.clone()), Ok(delta.clone()), Ok(stop.clone()), tail])
                    .boxed(),
            )
            .collect::<Vec<_>>()
            .await;
            assert!(events.iter().any(Result::is_err));
            assert!(events
                .iter()
                .flatten()
                .all(|frame| { !String::from_utf8_lossy(frame).contains("event: message_stop") }));
        }

        let trailing_body = [
            start.as_ref(),
            delta.as_ref(),
            stop.as_ref(),
            b"trailing data",
        ]
        .concat();
        let trailing = guard_stream(stream::iter([Ok(Bytes::from(trailing_body))]).boxed())
            .collect::<Vec<_>>()
            .await;
        assert!(trailing.iter().any(Result::is_err));
        assert!(trailing
            .iter()
            .flatten()
            .all(|frame| { !String::from_utf8_lossy(frame).contains("event: message_stop") }));

        let clean = guard_stream(stream::iter([Ok(start), Ok(delta), Ok(stop)]).boxed())
            .collect::<Vec<_>>()
            .await;
        assert!(clean.iter().all(Result::is_ok));
        let clean_body = clean
            .into_iter()
            .flat_map(|chunk| chunk.expect("clean stream chunk").to_vec())
            .collect::<Vec<_>>();
        assert!(String::from_utf8_lossy(&clean_body).contains("event: message_stop"));
    }

    #[tokio::test]
    async fn guarded_stream_rejects_a_frame_over_the_frame_bound() {
        // Exceed the bound by more than a chunk, so the partial frame crosses
        // it before the frame can complete.
        let body = stream_with_frame(&signature_delta_frame(MAX_STREAM_FRAME + 16 * 1024));
        let collected = guard_stream(in_chunks(&body, 8 * 1024))
            .collect::<Vec<_>>()
            .await;
        let error = collected
            .last()
            .expect("stream output")
            .as_ref()
            .expect_err("an oversized frame must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(collected.iter().filter(|chunk| chunk.is_err()).count(), 1);
    }

    async fn guard_log(body: &[u8]) -> String {
        capture_log(guard_stream(in_chunks(body, 8 * 1024)).collect::<Vec<_>>())
            .await
            .1
    }

    #[tokio::test]
    async fn guarded_stream_logs_the_rule_that_ended_it_without_content() {
        let oversized = stream_with_frame(&signature_delta_frame(MAX_STREAM_FRAME + 16 * 1024));
        let log = guard_log(&oversized).await;
        assert!(log.contains("reason=\"frame_limit\""), "log: {log}");
        assert!(log.contains("adapter=Mantle"), "log: {log}");
        assert!(!log.contains("AAAA"), "log carries stream bytes: {log}");

        let unknown = stream_with_frame(b"event: unknown\ndata: {\"type\":\"unknown\"}\n\n");
        assert_eq!(guard_log(&unknown).await, "");

        let mut after_terminal = stream_with_frame(&[]);
        after_terminal.extend_from_slice(b"event: ping\ndata: {\"type\":\"ping\"}\n\n");
        let log = guard_log(&after_terminal).await;
        assert!(log.contains("reason=\"data_after_terminal\""), "log: {log}");

        let valid = stream_with_frame(&signature_delta_frame(16));
        assert_eq!(guard_log(&valid).await, "");
    }

    #[tokio::test]
    async fn stream_identity_rejects_a_preamble_over_its_bound() {
        let mut ping = b"event: ping\ndata: {\"type\":\"ping\",\"pad\":\"".to_vec();
        ping.resize(ping.len() + MAX_STREAM_PREAMBLE, b'A');
        ping.extend_from_slice(b"\"}\n\n");
        let body = stream_with_frame(&[]);
        let mut oversized = ping;
        oversized.extend_from_slice(&body);
        assert!(matches!(
            validate_stream_identity(
                in_chunks(&oversized, 8 * 1024),
                TEST_RESPONSE_MODEL_A,
                TEST_MODEL_A
            )
            .await,
            Err(Reject::Upstream)
        ));
    }

    #[tokio::test]
    async fn guarded_stream_rejects_data_after_terminal_and_interrupted_transport() {
        let after_terminal = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a\",\"usage\":{\"input_tokens\":1}}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            "event: ping\ndata: {\"type\":\"ping\"}\n\n"
        );
        let chunks = stream::iter([Ok(Bytes::from_static(after_terminal.as_bytes()))]).boxed();
        let collected = guard_stream(chunks).collect::<Vec<_>>().await;
        assert_eq!(collected.len(), 1);
        assert_eq!(
            collected[0]
                .as_ref()
                .expect_err("data after terminal must fail")
                .kind(),
            io::ErrorKind::InvalidData
        );

        let interrupted = stream::iter([
            Ok(Bytes::from_static(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"test-model-a\",\"usage\":{\"input_tokens\":1}}}\n\n")),
            Err(io::Error::new(io::ErrorKind::ConnectionReset, "test interruption")),
        ]).boxed();
        let collected = guard_stream(interrupted).collect::<Vec<_>>().await;
        assert_eq!(collected.len(), 2);
        assert_eq!(
            collected[1]
                .as_ref()
                .expect_err("interrupted stream must fail")
                .kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[tokio::test]
    async fn local_proxy_rejects_query_path_and_ignores_unforwarded_workspace_header() {
        let (state, calls) = test_state().await;
        let response = handle_request(
            State(AppState(state.clone())),
            request("/v1/messages?workspace=attacker", VALID_BODY),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let mut workspace = request("/v1/messages", VALID_BODY);
        workspace
            .headers_mut()
            .insert("anthropic-workspace-id", HeaderValue::from_static("other"));
        let response = handle_request(State(AppState(state)), workspace).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn unbound_models_and_oversized_requests_are_rejected_before_dispatch() {
        let (state, calls) = test_state().await;
        let registry_snapshot = test_bindings_payload();
        let registry = MockBindingRegistry::start(&registry_snapshot, false).await;
        let state = registry.attach(state);
        let unbound = VALID_BODY.replace(TEST_MODEL_A, "unbound-model");
        let response = handle_request(
            State(AppState(state.clone())),
            request("/v1/messages", &unbound),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let oversized = request("/v1/messages", VALID_BODY)
            .map(|_| Body::from(vec![b' '; MAX_REQUEST_BODY + 1]));
        let response = handle_request(State(AppState(state)), oversized).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(registry.calls(), 1);
    }

    #[tokio::test]
    async fn execution_and_binding_revision_headers_must_be_single_and_exact() {
        let (state, calls) = test_state().await;
        let cases = [
            ("missing", {
                let mut request = request("/v1/messages", VALID_BODY);
                request.headers_mut().remove(EXECUTION_POLICY_HEADER);
                request
            }),
            ("duplicate", {
                let mut request = request("/v1/messages", VALID_BODY);
                request.headers_mut().append(
                    EXECUTION_POLICY_HEADER,
                    HeaderValue::from_static(EXACT_CANONICAL_NO_REPLAY_POLICY),
                );
                request
            }),
            ("wrong value", {
                let mut request = request("/v1/messages", VALID_BODY);
                request
                    .headers_mut()
                    .insert(EXECUTION_POLICY_HEADER, HeaderValue::from_static("true"));
                request
            }),
            ("missing binding revision", {
                let mut request = request("/v1/messages", VALID_BODY);
                request.headers_mut().remove(MODEL_BINDING_REVISION_HEADER);
                request
            }),
            ("duplicate binding revision", {
                let mut request = request("/v1/messages", VALID_BODY);
                request
                    .headers_mut()
                    .append(MODEL_BINDING_REVISION_HEADER, HeaderValue::from_static("8"));
                request
            }),
            ("noncanonical binding revision", {
                let mut request = request("/v1/messages", VALID_BODY);
                request.headers_mut().insert(
                    MODEL_BINDING_REVISION_HEADER,
                    HeaderValue::from_static("07"),
                );
                request
            }),
            ("empty beta token", {
                let mut request = request("/v1/messages", VALID_BODY);
                request.headers_mut().insert(
                    "anthropic-beta",
                    HeaderValue::from_static("future-feature,,interleaved-thinking-2025-05-14"),
                );
                request
            }),
            ("invalid beta token", {
                let mut request = request("/v1/messages", VALID_BODY);
                request
                    .headers_mut()
                    .insert("anthropic-beta", HeaderValue::from_static("future feature"));
                request
            }),
            ("duplicate beta header", {
                let mut request = request("/v1/messages", VALID_BODY);
                request
                    .headers_mut()
                    .insert("anthropic-beta", HeaderValue::from_static("future-feature"));
                request.headers_mut().append(
                    "anthropic-beta",
                    HeaderValue::from_static("another-feature"),
                );
                request
            }),
            ("non-visible beta byte", {
                let mut request = request("/v1/messages", VALID_BODY);
                request.headers_mut().insert(
                    "anthropic-beta",
                    HeaderValue::from_bytes(b"future-\xff").expect("opaque header byte"),
                );
                request
            }),
            ("overlong beta header", {
                let mut request = request("/v1/messages", VALID_BODY);
                let value = format!("future-{}", "x".repeat(MAX_ANTHROPIC_BETA_HEADER_BYTES));
                request.headers_mut().insert(
                    "anthropic-beta",
                    HeaderValue::from_str(&value).expect("long ASCII header"),
                );
                request
            }),
        ];
        for (label, request) in cases {
            let response = handle_request(State(AppState(state.clone())), request).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{label}");
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn lower_model_binding_revision_is_rejected_without_refresh() {
        for expired in [false, true] {
            let (state, upstream_calls) = test_state().await;
            if expired {
                expire_bindings(&state).await;
            }
            let registry = MockBindingRegistry::start(&test_bindings_payload(), false).await;
            let state = registry.attach(state);
            let request = request_with_revision("/v1/messages", VALID_BODY, "6");
            let response = handle_request(State(AppState(state)), request).await;

            assert_eq!(response.status(), StatusCode::CONFLICT, "expired={expired}");
            assert_eq!(registry.calls(), 0, "expired={expired}");
            assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn request_without_a_snapshot_joins_the_initial_refresh() {
        let (state, upstream_calls) = test_state().await;
        *state.bindings.write().await = MantleBindingStore::default();
        let registry = MockBindingRegistry::start(&test_bindings_payload(), true).await;
        let state = registry.attach(state);
        let response = handle_request(State(AppState(state)), request("/v1/messages", VALID_BODY));
        tokio::pin!(response);
        assert!(futures_util::poll!(&mut response).is_pending());
        registry.wait_for_call().await;
        assert!(futures_util::poll!(&mut response).is_pending());
        registry.release(1);

        assert_eq!(response.await.status(), StatusCode::OK);
        assert_eq!(registry.calls(), 1);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn newer_model_binding_revision_refreshes_before_dispatch() {
        let (state, upstream_calls) = test_state().await;
        let registry_snapshot = snapshot_with_model_revision(TEST_MODEL_REVISION_A + 1);
        let registry = MockBindingRegistry::start(&registry_snapshot, false).await;
        let state = registry.attach(state);
        let request = request_with_revision("/v1/messages", VALID_BODY, "8");

        let response = handle_request(State(AppState(state)), request).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(registry.calls(), 1);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn request_joins_one_startable_refresh_and_is_served() {
        let (state, upstream_calls) = test_state().await;
        let registry_snapshot = snapshot_with_model_revision(TEST_MODEL_REVISION_A + 1);
        let registry = MockBindingRegistry::start(&registry_snapshot, true).await;
        let state = registry.attach(state);
        let response = tokio::spawn(handle_request(
            State(AppState(state)),
            request_with_revision("/v1/messages", VALID_BODY, "8"),
        ));

        registry.wait_for_call().await;
        tokio::task::yield_now().await;
        assert!(
            !response.is_finished(),
            "request waits for the in-flight fetch"
        );
        assert_eq!(registry.calls(), 1);
        registry.release(1);

        assert_eq!(response.await.expect("request").status(), StatusCode::OK);
        assert_eq!(
            registry.calls(),
            1,
            "request must wait for exactly one fetch"
        );
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn refreshed_binding_revision_must_match_exactly() {
        for (row_revision, label) in [
            (TEST_MODEL_REVISION_A, "registry remains behind"),
            (TEST_MODEL_REVISION_A + 2, "registry advances past request"),
        ] {
            let (state, upstream_calls) = test_state().await;
            let registry_snapshot = if row_revision == TEST_MODEL_REVISION_A {
                test_bindings_payload()
            } else {
                snapshot_with_model_revision(row_revision)
            };
            let registry = MockBindingRegistry::start(&registry_snapshot, false).await;
            let state = registry.attach(state);
            let request = request_with_revision("/v1/messages", VALID_BODY, "8");

            let response = handle_request(State(AppState(state)), request).await;

            assert_eq!(response.status(), StatusCode::CONFLICT, "{label}");
            assert_eq!(registry.calls(), 1, "{label}");
            assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn concurrent_newer_revisions_share_one_refresh() {
        let (state, upstream_calls) = test_state().await;
        let registry_snapshot = snapshot_with_model_revision(TEST_MODEL_REVISION_A + 1);
        let registry = MockBindingRegistry::start(&registry_snapshot, true).await;
        let state = registry.attach(state);
        let requests = (0..8)
            .map(|_| {
                let state = state.clone();
                tokio::spawn(async move {
                    let mut request = request("/v1/messages", VALID_BODY);
                    request
                        .headers_mut()
                        .insert(MODEL_BINDING_REVISION_HEADER, HeaderValue::from_static("8"));
                    handle_request(State(AppState(state)), request).await
                })
            })
            .collect::<Vec<_>>();

        registry.wait_for_call().await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(registry.calls(), 1);
        registry.release(8);
        for request in requests {
            assert_eq!(
                request.await.expect("concurrent request").status(),
                StatusCode::OK
            );
        }
        assert_eq!(registry.calls(), 1);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 8);
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_waiter_rechecks_after_its_fetch_even_if_another_fetch_completed() {
        let clock_guard = paused_clock_guard();
        let (state, upstream_calls) = test_state().await;
        let registry = MockBindingRegistry::start(&test_bindings_payload(), true).await;
        let state = registry.attach(state);
        let mut status = state.refresh.refresh_status.subscribe();
        let observed = status.borrow_and_update().generation();
        let delayed = handle_request(
            State(AppState(state.clone())),
            request_with_revision("/v1/messages", VALID_BODY, "8"),
        );
        tokio::pin!(delayed);
        assert!(futures_util::poll!(&mut delayed).is_pending());
        registry.wait_for_call().await;
        registry.release(1);
        let _ = wait_for_generation(&mut status, observed).await;

        // Leave this request unpolled while another caller completes a refresh.
        tokio::time::advance(BINDINGS_ON_DEMAND_MIN_INTERVAL).await;
        let next = tokio::spawn(handle_request(
            State(AppState(state)),
            request_with_revision("/v1/messages", VALID_BODY, "8"),
        ));
        registry.wait_for_call().await;
        registry.release(1);
        assert_eq!(
            next.await.expect("second request").status(),
            StatusCode::CONFLICT
        );

        let polled = futures_util::poll!(&mut delayed);
        assert!(
            matches!(polled, std::task::Poll::Ready(ref response) if response.status() == StatusCode::CONFLICT),
            "a completed fetch must release its waiter even after later completions"
        );
        assert_eq!(registry.calls(), 2);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        clock_guard.abort();
    }

    #[tokio::test]
    async fn cancelled_request_does_not_cancel_the_shared_refresh() {
        let (state, upstream_calls) = test_state().await;
        let snapshot = snapshot_with_model_revision(TEST_MODEL_REVISION_A + 1);
        let registry = MockBindingRegistry::start(&snapshot, true).await;
        let state = registry.attach(state);
        let mut first = request("/v1/messages", VALID_BODY);
        first
            .headers_mut()
            .insert(MODEL_BINDING_REVISION_HEADER, HeaderValue::from_static("8"));
        let first_state = state.clone();
        let cancelled = tokio::spawn(handle_request(State(AppState(first_state)), first));
        registry.wait_for_call().await;
        cancelled.abort();
        assert!(cancelled
            .await
            .expect_err("cancelled request")
            .is_cancelled());

        let mut second = request("/v1/messages", VALID_BODY);
        second
            .headers_mut()
            .insert(MODEL_BINDING_REVISION_HEADER, HeaderValue::from_static("8"));
        let response = handle_request(State(AppState(state)), second);
        tokio::pin!(response);
        assert!(futures_util::poll!(&mut response).is_pending());
        registry.release(1);

        assert_eq!(response.await.status(), StatusCode::OK);
        assert_eq!(registry.calls(), 1);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_refreshes_obey_backoff_and_reset_after_recovery() {
        let (state, _) = test_state().await;
        let registry = MockBindingRegistry::start(&invalid_bindings_payload(), false).await;
        let state = registry.attach(state);
        let mut status = state.refresh.refresh_status.subscribe();
        let mut observed = status.borrow_and_update().generation();
        state.start_binding_refresher();

        registry.wait_for_call().await;
        observed = wait_for_generation(&mut status, observed).await;
        assert_eq!(registry.calls(), 1);
        let first_minimum = next_delay(1, 0.0);
        let first_maximum = next_delay(1, 1.0);
        tokio::time::advance(first_minimum.saturating_sub(Duration::from_millis(1))).await;
        tokio::task::yield_now().await;
        assert_eq!(registry.calls(), 1);
        tokio::time::advance(
            first_maximum
                .saturating_sub(first_minimum)
                .saturating_add(Duration::from_millis(1)),
        )
        .await;
        registry.wait_for_call().await;
        observed = wait_for_generation(&mut status, observed).await;
        assert_eq!(registry.calls(), 2);

        *registry.body.write().await = snapshot_json(&test_bindings_payload());
        let second_minimum = next_delay(2, 0.0);
        let second_maximum = next_delay(2, 1.0);
        tokio::time::advance(second_minimum.saturating_sub(Duration::from_millis(1))).await;
        tokio::task::yield_now().await;
        assert_eq!(registry.calls(), 2);
        tokio::time::advance(
            second_maximum
                .saturating_sub(second_minimum)
                .saturating_add(Duration::from_millis(1)),
        )
        .await;
        registry.wait_for_call().await;
        observed = wait_for_generation(&mut status, observed).await;
        assert_eq!(registry.calls(), 3);

        tokio::time::advance(Duration::from_secs(59)).await;
        tokio::task::yield_now().await;
        assert_eq!(registry.calls(), 3);
        tokio::time::advance(Duration::from_secs(2)).await;
        registry.wait_for_call().await;
        let _ = wait_for_generation(&mut status, observed).await;
        assert_eq!(registry.calls(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_initial_refresh_retries_after_backoff_without_dispatch() {
        let (state, upstream_calls) = test_state().await;
        *state.bindings.write().await = MantleBindingStore::default();
        let registry = MockBindingRegistry::start(&invalid_bindings_payload(), false).await;
        let state = registry.attach(state);
        let mut status = state.refresh.refresh_status.subscribe();
        let mut observed = status.borrow_and_update().generation();

        let response = tokio::spawn(handle_request(
            State(AppState(state.clone())),
            request("/v1/messages", VALID_BODY),
        ));
        registry.wait_for_call().await;
        let response = response.await.expect("initial request");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        observed = wait_for_generation(&mut status, observed).await;
        assert_eq!(registry.calls(), 1);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 0);

        let minimum = next_delay(1, 0.0);
        let maximum = next_delay(1, 1.0);
        tokio::time::advance(minimum.saturating_sub(Duration::from_millis(1))).await;
        tokio::task::yield_now().await;
        assert_eq!(registry.calls(), 1);
        tokio::time::advance(
            maximum
                .saturating_sub(minimum)
                .saturating_add(Duration::from_millis(1)),
        )
        .await;
        registry.wait_for_call().await;
        let _ = wait_for_generation(&mut status, observed).await;
        assert_eq!(registry.calls(), 2);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn on_demand_refresh_waits_out_minimum_gap_and_serves_new_revision() {
        let clock_guard = paused_clock_guard();
        let (state, upstream_calls) = test_state().await;
        let registry = MockBindingRegistry::start(&test_bindings_payload(), false).await;
        let state = registry.attach(state);
        let first = handle_request(
            State(AppState(state.clone())),
            request_with_revision("/v1/messages", VALID_BODY, "8"),
        );
        assert_eq!(first.await.status(), StatusCode::CONFLICT);
        assert_eq!(registry.calls(), 1);

        let newer_snapshot = snapshot_with_model_revision(TEST_MODEL_REVISION_A + 1);
        *registry.body.write().await = snapshot_json(&newer_snapshot);
        let second = handle_request(
            State(AppState(state)),
            request_with_revision("/v1/messages", VALID_BODY, "8"),
        );
        tokio::pin!(second);
        assert!(futures_util::poll!(&mut second).is_pending());
        tokio::time::advance(
            BINDINGS_ON_DEMAND_MIN_INTERVAL.saturating_sub(Duration::from_millis(1)),
        )
        .await;
        tokio::task::yield_now().await;
        assert_eq!(registry.calls(), 1);
        assert!(futures_util::poll!(&mut second).is_pending());

        tokio::time::advance(Duration::from_millis(1)).await;
        registry.wait_for_call().await;
        let response = second.await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(registry.calls(), 2);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        clock_guard.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn newer_revision_rejects_immediately_during_failure_backoff() {
        let clock_guard = paused_clock_guard();
        for (kind, expected_status, expired, model, revision) in [
            (
                "newer revision",
                StatusCode::CONFLICT,
                false,
                TEST_MODEL_A,
                "8",
            ),
            (
                "unknown model",
                StatusCode::BAD_REQUEST,
                false,
                "unknown-model",
                "7",
            ),
            (
                "expired snapshot",
                StatusCode::SERVICE_UNAVAILABLE,
                true,
                TEST_MODEL_A,
                "7",
            ),
        ] {
            let (state, upstream_calls) = test_state().await;
            if expired {
                expire_bindings(&state).await;
            }
            let registry = MockBindingRegistry::unavailable().await;
            let state = registry.attach(state);
            let body = VALID_BODY.replace(TEST_MODEL_A, model);
            let first = handle_request(
                State(AppState(state.clone())),
                request_with_revision("/v1/messages", &body, revision),
            );
            assert_eq!(first.await.status(), expected_status, "{kind}");
            assert_eq!(registry.calls(), 1, "{kind}");

            let second = handle_request(
                State(AppState(state)),
                request_with_revision("/v1/messages", &body, revision),
            );
            tokio::pin!(second);
            let polled = futures_util::poll!(&mut second);
            assert!(polled.is_ready(), "{kind} must reject immediately");
            let response = match polled {
                std::task::Poll::Ready(response) => Some(response),
                std::task::Poll::Pending => None,
            }
            .expect("an immediately rejected request must be ready");
            assert_eq!(response.status(), expected_status, "{kind}");
            assert_eq!(registry.calls(), 1, "{kind} must not start another fetch");
            assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        }
        clock_guard.abort();
    }

    const MODEL_B: &str = "future-model-2027-01";
    const SELECTOR_B: &str = "anthropic.future-model-2027-01-v1";
    const ECHO_B: &str = "future-model-2027-01-provider-echo";

    #[tokio::test]
    async fn newly_approved_unknown_model_refreshes_before_dispatch() {
        let (state, upstream_calls) = test_state_with_response(ECHO_B).await;
        let mut registry_snapshot = test_bindings_payload();
        registry_snapshot.revision += 1;
        registry_snapshot.bindings.insert(
            MODEL_B.to_owned(),
            mantle_row(MODEL_B, SELECTOR_B, ECHO_B, 11),
        );
        let registry = MockBindingRegistry::start(&registry_snapshot, false).await;
        let state = registry.attach(state);
        let body = VALID_BODY.replace(TEST_MODEL_A, MODEL_B);
        let mut request = request("/v1/messages", &body);
        request.headers_mut().insert(
            MODEL_BINDING_REVISION_HEADER,
            HeaderValue::from_static("11"),
        );

        let response = handle_request(State(AppState(state)), request).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(registry.calls(), 1);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        let body = to_bytes(response.into_body(), 4096)
            .await
            .expect("response body");
        let value: Value = serde_json::from_slice(&body).expect("JSON response");
        assert_eq!(value["model"], MODEL_B);
    }

    #[tokio::test]
    async fn rejected_v1_payload_does_not_renew_last_good_mantle_row() {
        let (state, upstream_calls) = test_state().await;
        expire_bindings(&state).await;
        let registry = MockBindingRegistry::start(&invalid_bindings_payload(), false).await;
        let state = registry.attach(state);
        let response = handle_request(
            State(AppState(state)),
            request_with_revision("/v1/messages", VALID_BODY, "7"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(registry.calls(), 1);
    }

    #[tokio::test]
    async fn expired_binding_snapshot_fails_closed_before_upstream_dispatch() {
        let (state, calls) = test_state().await;
        expire_bindings(&state).await;
        let registry = MockBindingRegistry::unavailable().await;
        let state = registry.attach(state);
        let response =
            handle_request(State(AppState(state)), request("/v1/messages", VALID_BODY)).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(registry.calls(), 1);
    }

    #[tokio::test]
    async fn failed_on_demand_refresh_does_not_restore_expired_bindings() {
        let (state, upstream_calls) = test_state().await;
        expire_bindings(&state).await;
        let registry = MockBindingRegistry::unavailable().await;
        let state = registry.attach(state);
        let request = request_with_revision("/v1/messages", VALID_BODY, "8");

        let response = handle_request(State(AppState(state)), request).await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(registry.calls(), 1);
        assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn binding_changes_during_body_collection_reject_before_dispatch() {
        for change in ["revision", "removal", "expiry"] {
            let (state, calls) = test_state().await;
            let mut revoked = test_bindings_payload();
            revoked.revision += 1;
            revoked.bindings.clear();
            let registry = if change == "expiry" {
                MockBindingRegistry::unavailable().await
            } else {
                MockBindingRegistry::start(&revoked, false).await
            };
            let state = registry.attach(state);
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let body = Body::from_stream(stream::once(async move {
                started_tx.send(()).expect("signal body collection");
                release_rx.await.expect("release body collection");
                Ok::<_, io::Error>(Bytes::from_static(VALID_BODY.as_bytes()))
            }));
            let request = request("/v1/messages", VALID_BODY).map(|_| body);
            let request_state = state.clone();
            let pending = tokio::spawn(async move {
                handle_request(State(AppState(request_state)), request).await
            });
            started_rx.await.expect("body collection started");
            {
                let mut cache = state.bindings.write().await;
                if change == "expiry" {
                    cache.current.as_mut().expect("test snapshot").fetched_at = Instant::now()
                        .checked_sub(BINDINGS_FRESHNESS_TTL + Duration::from_secs(1))
                        .expect("expiry instant");
                } else {
                    let mut snapshot = test_bindings_payload();
                    snapshot.revision += 1;
                    if change == "removal" {
                        snapshot.bindings.clear();
                    } else {
                        snapshot
                            .bindings
                            .get_mut(TEST_MODEL_A)
                            .expect("test row")
                            .revision += 1;
                    }
                    cache
                        .apply(snapshot, Instant::now())
                        .expect("updated snapshot");
                }
            }
            release_tx.send(()).expect("release request body");
            let response = pending.await.expect("request completes");
            let expected = match change {
                "revision" => StatusCode::CONFLICT,
                "removal" => StatusCode::BAD_REQUEST,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            assert_eq!(response.status(), expected, "{change}");
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::Relaxed),
                0,
                "{change}"
            );
            assert_eq!(
                registry.calls(),
                usize::from(change != "revision"),
                "{change} must use the mock registry when refreshing"
            );
        }
    }

    async fn future_model_upstream(
        calls: Arc<std::sync::atomic::AtomicUsize>,
    ) -> (String, JoinHandle<()>) {
        use std::sync::atomic::Ordering;
        let upstream_app = Router::new().route(
            "/anthropic/v1/messages",
            post(move |request: Request<Body>| {
                let upstream_calls = calls.clone();
                async move {
                    upstream_calls.fetch_add(1, Ordering::Relaxed);
                    let body = to_bytes(request.into_body(), MAX_REQUEST_BODY)
                        .await
                        .expect("upstream request body");
                    let request: Value = serde_json::from_slice(&body).expect("request json");
                    let selector = request["model"].as_str().expect("model selector");
                    let (expected_selector, raw_model) = if selector == TEST_SELECTOR_A {
                        (TEST_SELECTOR_A, TEST_RESPONSE_MODEL_A)
                    } else {
                        (SELECTOR_B, ECHO_B)
                    };
                    assert_eq!(selector, expected_selector);
                    if request["stream"] == true {
                        let message_start = json!({
                            "type": "message_start",
                            "message": {
                                "model": raw_model,
                                "usage": {"input_tokens": 1},
                            },
                        });
                        let message_delta = json!({
                            "type": "message_delta",
                            "delta": {"stop_reason": "end_turn"},
                            "usage": {"output_tokens": 1},
                        });
                        let message_stop = json!({"type": "message_stop"});
                        let body = format!(
                            "event: message_start\ndata: {message_start}\n\nevent: message_delta\ndata: {message_delta}\n\nevent: message_stop\ndata: {message_stop}\n\n"
                        );
                        ([(CONTENT_TYPE, "text/event-stream")], body)
                    } else {
                        (
                            [(CONTENT_TYPE, "application/json")],
                            json!({
                                "model": raw_model,
                                "usage": {"input_tokens": 1, "output_tokens": 1},
                            })
                            .to_string(),
                        )
                    }
                }
            }),
        );
        let upstream_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("upstream listener");
        let upstream_addr = upstream_listener.local_addr().expect("upstream address");
        let upstream_task = tokio::spawn(async move {
            axum::serve(upstream_listener, upstream_app)
                .await
                .expect("upstream");
        });

        (
            format!("http://{upstream_addr}/anthropic/v1/messages"),
            upstream_task,
        )
    }

    async fn start_test_adapter(state: &BedrockMantleState) -> (String, JoinHandle<()>) {
        let adapter_app = Router::new()
            .route("/v1/messages", any(handle_request))
            .with_state(AppState(state.clone()));
        let adapter_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("adapter listener");
        let adapter_addr = adapter_listener.local_addr().expect("adapter address");
        let adapter_task = tokio::spawn(async move {
            axum::serve(adapter_listener, adapter_app)
                .await
                .expect("adapter");
        });
        let adapter_url = format!("http://{adapter_addr}/v1/messages");
        (adapter_url, adapter_task)
    }

    async fn assert_future_model_responses(client: &Client, adapter_url: &str, request: &str) {
        let response = test_adapter_request(client, adapter_url, request, "11").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(MODEL_BINDING_REVISION_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some("11")
        );
        let body = response.bytes().await.expect("buffered body");
        let value: Value = serde_json::from_slice(&body).expect("canonical body");
        assert_eq!(value["model"], MODEL_B);

        let stream = request.replace("\"max_tokens\":32,", "\"max_tokens\":32,\"stream\":true,");
        let response = test_adapter_request(client, adapter_url, &stream, "11").await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.bytes().await.expect("stream body");
        let text = std::str::from_utf8(&body).expect("SSE body");
        assert!(text.contains(MODEL_B));
        assert!(!text.contains(ECHO_B));
    }

    #[tokio::test]
    async fn running_adapter_installs_and_revokes_future_bindings() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let (url, upstream_task) = future_model_upstream(calls.clone()).await;
        let initial = test_bindings_payload();
        let state = BedrockMantleState::for_test(&url, "Bearer configured-only");
        let binding_b = mantle_row(MODEL_B, SELECTOR_B, ECHO_B, 11);
        let mut added_snapshot = initial.clone();
        added_snapshot.revision = 11;
        added_snapshot
            .bindings
            .insert(MODEL_B.to_owned(), binding_b);

        let registry = MockBindingRegistry::start(&initial, false).await;
        let state = registry.attach(state);
        state
            .refresh_bindings()
            .await
            .expect("install initial model binding");

        let (adapter_url, adapter_task) = start_test_adapter(&state).await;
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("adapter test client");

        let denied_before_refresh = format!(
            r#"{{"model":"{MODEL_B}","max_tokens":32,"messages":[{{"role":"user","content":"future"}}]}}"#
        );
        let response = test_adapter_request(&client, &adapter_url, VALID_BODY, "7").await;
        assert_eq!(response.status(), StatusCode::OK);
        let response =
            test_adapter_request(&client, &adapter_url, &denied_before_refresh, "11").await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        *registry.body.write().await = snapshot_json(&added_snapshot);
        state
            .refresh_bindings()
            .await
            .expect("install future model binding into running adapter");

        assert_future_model_responses(&client, &adapter_url, &denied_before_refresh).await;
        assert_eq!(calls.load(Ordering::Relaxed), 3);

        let mut revoked_snapshot = initial;
        revoked_snapshot.revision = 12;
        *registry.body.write().await = snapshot_json(&revoked_snapshot);
        state.refresh_bindings().await.expect("revoke future model");
        tokio::time::pause();
        tokio::time::advance(BINDINGS_ON_DEMAND_MIN_INTERVAL).await;
        // Paused time auto-advances whenever every task waits on I/O, which
        // would fire the client's request timeout before the adapter answers.
        tokio::time::resume();
        let response =
            test_adapter_request(&client, &adapter_url, &denied_before_refresh, "11").await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let mut readded_snapshot = added_snapshot;
        readded_snapshot.revision = 13;
        readded_snapshot
            .bindings
            .get_mut(MODEL_B)
            .expect("added model")
            .revision = 13;
        *registry.body.write().await = snapshot_json(&readded_snapshot);
        state.refresh_bindings().await.expect("new row revision");
        let response =
            test_adapter_request(&client, &adapter_url, &denied_before_refresh, "11").await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(calls.load(Ordering::Relaxed), 3);

        adapter_task.abort();
        upstream_task.abort();
    }

    async fn test_adapter_request(
        client: &Client,
        url: &str,
        body: &str,
        revision: &str,
    ) -> reqwest::Response {
        client
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .header("anthropic-version", ANTHROPIC_VERSION)
            .header(EXECUTION_POLICY_HEADER, EXACT_CANONICAL_NO_REPLAY_POLICY)
            .header(MODEL_BINDING_REVISION_HEADER, revision)
            .body(body.to_owned())
            .send()
            .await
            .expect("adapter response")
    }

    fn snapshot_json(snapshot: &BindingsSnapshot) -> Vec<u8> {
        let bindings = snapshot
            .bindings
            .values()
            .map(|binding| {
                json!({
                    "provider": binding.provider,
                    "model": binding.model,
                    "upstream_model": binding.upstream_model,
                    "response_model": binding.response_model,
                    "revision": binding.revision,
                })
            })
            .collect::<Vec<_>>();
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "network": snapshot.network,
            "revision": snapshot.revision,
            "bindings": bindings,
        }))
        .expect("snapshot JSON")
    }

    #[tokio::test]
    async fn failed_upstream_dispatch_is_attempted_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let attempts = std::sync::Arc::new(AtomicUsize::new(0));
        let recorded = attempts.clone();
        let accept_task = tokio::spawn(async move {
            if listener.accept().await.is_ok() {
                recorded.fetch_add(1, Ordering::Relaxed);
            }
            if tokio::time::timeout(Duration::from_millis(250), listener.accept())
                .await
                .is_ok()
            {
                recorded.fetch_add(1, Ordering::Relaxed);
            }
        });
        let url = format!("http://{address}/anthropic/v1/messages");
        let state = BedrockMantleState::for_test(&url, "Bearer configured-only");
        let response =
            handle_request(State(AppState(state)), request("/v1/messages", VALID_BODY)).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        accept_task.await.expect("accept task");
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn proxy_forwards_anthropic_beta_and_rewrites_only_model() {
        let received = std::sync::Arc::new(std::sync::Mutex::new(None));
        let capture = received.clone();
        let upstream_app = Router::new().route(
            "/anthropic/v1/messages",
            post(move |request: Request<Body>| {
                let capture = capture.clone();
                async move {
                    let headers = request.headers().clone();
                    let body = to_bytes(request.into_body(), MAX_REQUEST_BODY)
                        .await
                        .expect("body");
                    *capture.lock().expect("capture") = Some((headers, body.to_vec()));
                    (
                        [(CONTENT_TYPE, "application/json")],
                        r#"{"model":"test-model-a-provider-echo","id":"msg_1","usage":{"input_tokens":1,"output_tokens":1}}"#,
                    )
                }
            }),
        );
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let upstream_addr = upstream_listener.local_addr().expect("address");
        let upstream_task: JoinHandle<()> = tokio::spawn(async move {
            axum::serve(upstream_listener, upstream_app)
                .await
                .expect("upstream");
        });
        let url = format!("http://{upstream_addr}/anthropic/v1/messages");
        let state = BedrockMantleState::for_test(&url, "Bearer configured-only");
        let mut request = request("/v1/messages", VALID_BODY);
        request.headers_mut().insert(
            "authorization",
            HeaderValue::from_static("Bearer buyer-secret"),
        );
        request
            .headers_mut()
            .insert("x-private", HeaderValue::from_static("must-not-forward"));
        request
            .headers_mut()
            .insert("x-api-key", HeaderValue::from_static("buyer-api-key"));
        request.headers_mut().insert(
            "anthropic-beta",
            HeaderValue::from_static("future-feature, interleaved-thinking-2025-05-14"),
        );
        request.headers_mut().insert(
            "anthropic-workspace-id",
            HeaderValue::from_static("buyer-workspace"),
        );
        request.headers_mut().insert(
            "x-amzn-bedrock-session-token",
            HeaderValue::from_static("buyer-session-token"),
        );
        let response = handle_request(State(AppState(state)), request).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(MODEL_BINDING_REVISION_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some("7")
        );
        let raw = to_bytes(response.into_body(), MAX_RESPONSE_BODY)
            .await
            .expect("response body");
        let canonical: Value = serde_json::from_slice(&raw).expect("canonical JSON");
        assert_eq!(canonical["model"], TEST_MODEL_A);
        let (headers, sent) = received
            .lock()
            .expect("capture")
            .take()
            .expect("upstream request");
        let value: Value = serde_json::from_slice(&sent).expect("sent json");
        assert_eq!(value["model"], TEST_SELECTOR_A);
        assert_eq!(
            headers
                .get(AUTHORIZATION)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer configured-only")
        );
        assert_eq!(
            headers
                .get("anthropic-version")
                .and_then(|value| value.to_str().ok()),
            Some(ANTHROPIC_VERSION)
        );
        assert!(headers.get("x-private").is_none());
        assert!(headers.get("x-api-key").is_none());
        assert_eq!(
            headers
                .get("anthropic-beta")
                .and_then(|value| value.to_str().ok()),
            Some("future-feature, interleaved-thinking-2025-05-14")
        );
        assert!(headers.get("anthropic-workspace-id").is_none());
        assert!(headers.get("x-amzn-bedrock-session-token").is_none());
        assert!(headers.get(EXECUTION_POLICY_HEADER).is_none());
        upstream_task.abort();
    }

    #[tokio::test]
    async fn opus_55_adaptive_summarized_body_and_effort_are_forwarded_with_bound_model() {
        const MODEL: &str = "claude-opus-5-5";
        const SELECTOR: &str = "anthropic.claude-opus-5-5-v1";
        const RESPONSE_MODEL: &str = "claude-opus-5-5-bedrock-echo";

        let received = std::sync::Arc::new(std::sync::Mutex::new(None));
        let capture = received.clone();
        let upstream_app = Router::new().route(
            "/anthropic/v1/messages",
            post(move |request: Request<Body>| {
                let capture = capture.clone();
                async move {
                    let headers = request.headers().clone();
                    let body = to_bytes(request.into_body(), MAX_REQUEST_BODY)
                        .await
                        .expect("body");
                    *capture.lock().expect("capture") = Some((headers, body.to_vec()));
                    let message_start = json!({
                        "type": "message_start",
                        "message": {
                            "model": RESPONSE_MODEL,
                            "usage": {"input_tokens": 1},
                        },
                    });
                    let message_delta = json!({
                        "type": "message_delta",
                        "usage": {"output_tokens": 1},
                    });
                    let message_stop = json!({ "type": "message_stop" });
                    let body = format!(
                        "event: message_start\ndata: {message_start}\n\nevent: message_delta\ndata: {message_delta}\n\nevent: message_stop\ndata: {message_stop}\n\n"
                    );
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/event-stream")
                        .body(Body::from(body))
                        .expect("stream response")
                }
            }),
        );
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let upstream_addr = upstream_listener.local_addr().expect("address");
        let upstream_task = tokio::spawn(async move {
            axum::serve(upstream_listener, upstream_app)
                .await
                .expect("upstream");
        });
        let state = BedrockMantleState::for_test(
            &format!("http://{upstream_addr}/anthropic/v1/messages"),
            "Bearer configured-only",
        );
        install_test_binding(&state, MODEL, SELECTOR, RESPONSE_MODEL, 11).await;

        let mut body = json!({
            "model": MODEL,
            "stream": true,
            "max_tokens": 16,
            "thinking": { "type": "adaptive", "display": "summarized" },
            "output_config": { "effort": "medium" },
            "messages": [{ "role": "user", "content": "Reason about this." }]
        });
        let mut request = request("/v1/messages", &body.to_string());
        request.headers_mut().insert(
            MODEL_BINDING_REVISION_HEADER,
            HeaderValue::from_static("11"),
        );
        let response = handle_request(State(AppState(state)), request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let response_body = to_bytes(response.into_body(), MAX_RESPONSE_BODY)
            .await
            .expect("stream body");
        assert!(String::from_utf8_lossy(&response_body).contains(MODEL));

        body["model"] = json!(SELECTOR);
        let (headers, sent) = received
            .lock()
            .expect("capture")
            .take()
            .expect("upstream request");
        let sent: Value = serde_json::from_slice(&sent).expect("sent JSON");
        assert_eq!(sent, body);
        assert_eq!(
            headers
                .get(AUTHORIZATION)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer configured-only")
        );
        upstream_task.abort();
    }

    #[tokio::test]
    async fn unknown_request_fields_and_content_blocks_are_forwarded_unchanged() {
        const SELECTOR: &str = "anthropic.test-model-a-v1";
        let received = std::sync::Arc::new(std::sync::Mutex::new(None));
        let capture = received.clone();
        let upstream_app = Router::new().route(
            "/anthropic/v1/messages",
            post(move |request: Request<Body>| {
                let capture = capture.clone();
                async move {
                    let headers = request.headers().clone();
                    let body = to_bytes(request.into_body(), MAX_REQUEST_BODY)
                        .await
                        .expect("body");
                    *capture.lock().expect("capture") = Some((headers, body.to_vec()));
                    (
                        [(CONTENT_TYPE, "application/json")],
                        json!({
                            "model": TEST_RESPONSE_MODEL_A,
                            "usage": {"input_tokens": 1, "output_tokens": 1},
                        })
                        .to_string(),
                    )
                }
            }),
        );
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let upstream_addr = upstream_listener.local_addr().expect("address");
        let upstream_task = tokio::spawn(async move {
            axum::serve(upstream_listener, upstream_app)
                .await
                .expect("upstream");
        });
        let state = BedrockMantleState::for_test(
            &format!("http://{upstream_addr}/anthropic/v1/messages"),
            "Bearer configured-only",
        );
        let mut body = json!({
            "model": TEST_MODEL_A,
            "max_tokens": 16,
            "messages": [{
                "role": "user",
                "content": [{
                    "type": "future_content_block",
                    "payload": { "preserve": [1, 2, 3] }
                }]
            }],
            "future_top_level_field": { "preserve": true }
        });
        let request = request("/v1/messages", &body.to_string());
        let response = handle_request(State(AppState(state)), request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let (headers, sent) = received
            .lock()
            .expect("capture")
            .take()
            .expect("upstream request");
        body["model"] = json!(SELECTOR);
        assert!(headers.get("anthropic-beta").is_none());
        assert_eq!(
            serde_json::from_slice::<Value>(&sent).expect("sent JSON"),
            body
        );
        upstream_task.abort();
    }

    async fn install_test_binding(
        state: &BedrockMantleState,
        model: &str,
        selector: &str,
        response_model: &str,
        revision: u64,
    ) {
        let mut cache = state.bindings.write().await;
        let mut snapshot = cache
            .current
            .as_ref()
            .expect("test binding snapshot")
            .snapshot
            .clone();
        snapshot.revision = revision;
        snapshot.bindings.insert(
            model.to_owned(),
            mantle_row(model, selector, response_model, revision),
        );
        cache.apply(snapshot, Instant::now()).expect("test binding");
    }

    fn snapshot_with_model_revision(revision: u64) -> BindingsSnapshot {
        let mut snapshot = test_bindings_payload();
        snapshot.revision += 1;
        snapshot
            .bindings
            .get_mut(TEST_MODEL_A)
            .expect("test binding")
            .revision = revision;
        snapshot
    }

    fn invalid_bindings_payload() -> BindingsSnapshot {
        let mut snapshot = test_bindings_payload();
        snapshot.network = "testnet".to_owned();
        snapshot
    }

    async fn expire_bindings(state: &BedrockMantleState) {
        let mut cache = state.bindings.write().await;
        cache.current.as_mut().expect("test snapshot").fetched_at = Instant::now()
            .checked_sub(BINDINGS_FRESHNESS_TTL + Duration::from_secs(1))
            .expect("expiry instant");
    }

    fn paused_clock_guard() -> JoinHandle<()> {
        tokio::spawn(async {
            loop {
                // Keep the paused clock from auto-advancing while this spinner yields.
                tokio::task::yield_now().await;
            }
        })
    }

    async fn wait_for_generation(
        receiver: &mut watch::Receiver<BindingRefreshStatus>,
        previous: u64,
    ) -> u64 {
        loop {
            let current = receiver.borrow_and_update().generation();
            if current != previous {
                return current;
            }
            receiver.changed().await.expect("binding refresh status");
        }
    }

    struct MockBindingRegistry {
        origin: String,
        url: String,
        body: Arc<RwLock<Vec<u8>>>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
        v2_calls: Arc<std::sync::atomic::AtomicUsize>,
        entered: Arc<tokio::sync::Semaphore>,
        release: Arc<tokio::sync::Semaphore>,
        task: JoinHandle<()>,
    }

    impl MockBindingRegistry {
        async fn unavailable() -> Self {
            let registry = Self::start(&test_bindings_payload(), false).await;
            registry.body.write().await.clear();
            registry
        }

        async fn start(snapshot: &BindingsSnapshot, blocked: bool) -> Self {
            Self::start_with_v2_response(snapshot, blocked, StatusCode::NOT_FOUND, Vec::new()).await
        }

        async fn start_with_v2_response(
            snapshot: &BindingsSnapshot,
            blocked: bool,
            v2_status: StatusCode,
            v2_body: Vec<u8>,
        ) -> Self {
            let body = Arc::new(RwLock::new(snapshot_json(snapshot)));
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let v2_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let entered = Arc::new(tokio::sync::Semaphore::new(0));
            let release = Arc::new(tokio::sync::Semaphore::new(0));
            let registry_body = body.clone();
            let registry_calls = calls.clone();
            let registry_v2_calls = v2_calls.clone();
            let registry_entered = entered.clone();
            let registry_release = release.clone();
            let v2_app = get(move || {
                let calls = registry_v2_calls.clone();
                let body = v2_body.clone();
                async move {
                    calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    (v2_status, [(CONTENT_TYPE, "application/json")], body)
                }
            });
            let registry_app = Router::new()
                .route(
                    BEDROCK_BINDINGS_PATH,
                    get(move || {
                        let body = registry_body.clone();
                        let calls = registry_calls.clone();
                        let entered = registry_entered.clone();
                        let release = registry_release.clone();
                        async move {
                            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            entered.add_permits(1);
                            if blocked {
                                release
                                    .acquire()
                                    .await
                                    .expect("registry response release")
                                    .forget();
                            }
                            let body = body.read().await.clone();
                            let status = if body.is_empty() {
                                StatusCode::SERVICE_UNAVAILABLE
                            } else {
                                StatusCode::OK
                            };
                            (status, [(CONTENT_TYPE, "application/json")], body)
                        }
                    }),
                )
                .route(BEDROCK_RUNTIME_BINDINGS_PATH, v2_app);
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("registry listener");
            let address = listener.local_addr().expect("registry address");
            let task = tokio::spawn(async move {
                axum::serve(listener, registry_app)
                    .await
                    .expect("mock registry");
            });
            let origin = format!("http://{address}");
            Self {
                url: format!("{origin}{BEDROCK_BINDINGS_PATH}"),
                origin,
                body,
                calls,
                v2_calls,
                entered,
                release,
                task,
            }
        }

        fn attach(&self, state: BedrockMantleState) -> BedrockMantleState {
            state.with_test_registry_url(&self.url)
        }

        fn v2_url(&self) -> String {
            format!("{}{BEDROCK_RUNTIME_BINDINGS_PATH}", self.origin)
        }

        async fn wait_for_call(&self) {
            self.entered
                .acquire()
                .await
                .expect("mock registry semaphore")
                .forget();
        }

        fn release(&self, count: usize) {
            self.release.add_permits(count);
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn v2_calls(&self) -> usize {
            self.v2_calls.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    impl Drop for MockBindingRegistry {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn request(uri: &str, body: &str) -> Request<Body> {
        request_with_revision(uri, body, "7")
    }

    fn request_with_revision(uri: &str, body: &str, revision: &str) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .header("anthropic-version", ANTHROPIC_VERSION)
            .header(EXECUTION_POLICY_HEADER, EXACT_CANONICAL_NO_REPLAY_POLICY)
            .header(MODEL_BINDING_REVISION_HEADER, revision)
            .body(Body::from(body.to_owned()))
            .expect("request")
    }

    async fn test_state() -> (
        BedrockMantleState,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        test_state_with_response(TEST_RESPONSE_MODEL_A).await
    }

    async fn test_state_with_response(
        response_model: &'static str,
    ) -> (
        BedrockMantleState,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = count.clone();
        let upstream_app = Router::new().route(
            "/anthropic/v1/messages",
            post(move || {
                let calls = calls.clone();
                async move {
                    calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let body = json!({
                        "model": response_model,
                        "usage": {"input_tokens": 1, "output_tokens": 1},
                    })
                    .to_string();
                    ([(CONTENT_TYPE, "application/json")], body)
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            axum::serve(listener, upstream_app).await.expect("upstream");
        });
        let state = BedrockMantleState::for_test(
            &format!("http://{address}/anthropic/v1/messages"),
            "Bearer configured-only",
        );
        (state, count)
    }
}
