//! Registry-bound Chat Completions and Messages on Bedrock Runtime.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use axum::{
    body::{to_bytes, Body, Bytes},
    extract::State,
    http::{
        header::{CONTENT_TYPE, RETRY_AFTER},
        HeaderValue, Method, Request, Response, StatusCode,
    },
    routing::any,
    Router,
};
use bytes::BytesMut;
use futures_util::{stream, StreamExt};
use gm_bedrock_verify::{
    sign_request_with_payload_checksum, valid_region, BedrockApiFormat, BedrockBindingEndpoint,
    BedrockCredentials, RegionVerificationInputs, SigningRequest, BEDROCK_BINDINGS_PATH,
};
#[cfg(test)]
use reqwest::redirect::Policy;
use reqwest::{Client, Url};
use serde_json::{value::to_raw_value, value::RawValue, Map, Value};
use tokio::{
    net::TcpListener,
    sync::{watch, Notify, RwLock},
    time::Instant as TokioInstant,
};
use tracing::info;

use crate::bedrock_runtime_verify::BedrockVerificationSettings;
use crate::{
    bedrock_bindings::{
        read_bounded_body, registry_url_for_network, response_has_content_type, BindingCache,
        BindingLookupFailure, BindingRefreshControl, BindingStore, BindingsSnapshot,
        BoundedBodyError, ModelBinding,
    },
    bedrock_mantle::{
        is_blank_sse, is_upstream_error, production_http_client_with_user_agent,
        response as mantle_response, response_with_binding_revision, rewrite_model,
        rewrite_raw_fields, signals_prompt_too_long, validate_execution_headers, SseFrame,
        SseFramer, ERROR_BODY_WAIT, MAX_ERROR_BODY, MAX_REQUEST_BODY, MAX_RESPONSE_BODY,
        MAX_STREAM_FRAME, MAX_STREAM_PREAMBLE, MODEL_BINDING_REVISION_HEADER,
    },
    strict_json::parse_unique_json,
    upstream_proxy::retry_after_secs,
    usage::{require_billable, Counts},
};

/// Loopback address used by the Runtime adapter.
pub const BEDROCK_RUNTIME_BIND_ADDR: &str = "127.0.0.1:8086";

const BEDROCK_RUNTIME_PATH: &str = "/v1/chat/completions";
const BEDROCK_RUNTIME_MESSAGES_PATH: &str = "/v1/messages";
const BEDROCK_RUNTIME_USER_AGENT: &str = "gm-bedrock-runtime-adapter/1";
const BEDROCK_RUNTIME_UPSTREAM_PATH: &str = "/openai/v1/chat/completions";
const BEDROCK_RUNTIME_MESSAGES_UPSTREAM_PATH: &str = "/anthropic/v1/messages";
#[cfg(test)]
const EMPTY_RETENTION_INTERSECTION_ERROR: &str =
    "Runtime binding verification region has no shared retention mode";
#[cfg(test)]
use gm_bedrock_verify::{parse_bindings_v2 as parse_bindings_payload, runtime_verification_inputs};
type BoxBodyStream = futures_util::stream::BoxStream<'static, Result<Bytes, io::Error>>;

struct RuntimeSharedState {
    bindings: BindingCache,
    verification_inputs: BTreeMap<String, RegionVerificationInputs>,
    verification_gate: VerificationGate,
    snapshot_updates: watch::Sender<u64>,
}

impl Default for RuntimeSharedState {
    fn default() -> Self {
        let (snapshot_updates, _) = watch::channel(0);
        Self {
            bindings: BindingCache::default(),
            verification_inputs: BTreeMap::new(),
            verification_gate: VerificationGate::default(),
            snapshot_updates,
        }
    }
}

impl BindingStore for RuntimeSharedState {
    fn cache(&self) -> &BindingCache {
        &self.bindings
    }

    fn apply_snapshot(
        &mut self,
        snapshot: BindingsSnapshot,
        now: Instant,
    ) -> Result<(), &'static str> {
        let inputs = self.bindings.install(snapshot, now)?;
        let changed_at = TokioInstant::now();
        for (region, next) in &inputs {
            if self.verification_inputs.get(region) != Some(next) {
                self.verification_gate
                    .reset_for_input_change(region, changed_at);
            }
        }
        self.verification_inputs = inputs;
        self.snapshot_updates
            .send_modify(|generation| *generation = generation.wrapping_add(1));
        Ok(())
    }
}

// A verifier can report a failed call synchronously, even when a request
// holds the snapshot read lock. No lock is held across an await.
#[derive(Clone, Default)]
pub(crate) struct RegionSuspension(Arc<std::sync::Mutex<Option<TokioInstant>>>);

impl RegionSuspension {
    pub(crate) fn record(&self, at: TokioInstant) {
        let mut since = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if since.is_none_or(|previous| at > previous) {
            *since = Some(at);
        }
    }

    fn latest(&self) -> Option<TokioInstant> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Clone, Default)]
struct RegionVerificationTimes {
    fast_verified_at: Option<TokioInstant>,
    full_verified_at: Option<TokioInstant>,
    full_verified_selectors: BTreeSet<String>,
    inputs_changed_at: Option<TokioInstant>,
    /// Both tiers were fresh together at least once, so the region could serve.
    admitted: bool,
    /// Both tiers must pass checks started after the most recent suspension.
    suspension: RegionSuspension,
}

impl RegionVerificationTimes {
    fn serves(
        &self,
        now: TokioInstant,
        fast_freshness: Duration,
        full_freshness: Duration,
    ) -> bool {
        self.suspension.latest().is_none_or(|since| {
            self.fast_verified_at.is_some_and(|at| at > since)
                && self.full_verified_at.is_some_and(|at| at > since)
        }) && is_fresh(self.fast_verified_at, now, fast_freshness)
            && is_fresh(self.full_verified_at, now, full_freshness)
    }
}

/// Freshness state used to fail closed until both regional checks have passed.
#[derive(Clone)]
pub struct VerificationGate {
    regions: BTreeMap<String, RegionVerificationTimes>,
    fast_freshness: Duration,
    full_freshness: Duration,
}

impl Default for VerificationGate {
    fn default() -> Self {
        let settings = BedrockVerificationSettings::default();
        Self {
            regions: BTreeMap::new(),
            fast_freshness: settings.fast_freshness(),
            full_freshness: settings.full_freshness(),
        }
    }
}

impl VerificationGate {
    /// Return whether both required verification tiers are fresh for a region.
    #[cfg(test)]
    pub(crate) fn region_is_fresh(&self, region: &str, now: TokioInstant) -> bool {
        self.regions
            .get(region)
            .is_some_and(|times| times.serves(now, self.fast_freshness, self.full_freshness))
    }

    /// Return whether both tiers are fresh and the full sweep verified this selector.
    #[must_use]
    pub(crate) fn region_is_fresh_for_selector(
        &self,
        region: &str,
        selector: &str,
        now: TokioInstant,
    ) -> bool {
        self.regions.get(region).is_some_and(|times| {
            times.full_verified_selectors.contains(selector)
                && times.serves(now, self.fast_freshness, self.full_freshness)
        })
    }

    fn configure_freshness(&mut self, settings: BedrockVerificationSettings) {
        self.fast_freshness = settings.fast_freshness();
        self.full_freshness = settings.full_freshness();
    }

    // A check may finish after another check closed the region. Only work
    // started after the most recent closure can contribute to admission.
    fn record_verification(
        &mut self,
        region: &str,
        at: TokioInstant,
        record: impl FnOnce(&mut RegionVerificationTimes),
    ) -> bool {
        let times = self.regions.entry(region.to_owned()).or_default();
        if times.suspension.latest().is_some_and(|since| at <= since) {
            return false;
        }
        record(times);
        times.admitted |= times.serves(
            TokioInstant::now(),
            self.fast_freshness,
            self.full_freshness,
        );
        true
    }

    pub(crate) fn mark_fast_verified(&mut self, region: &str, at: TokioInstant) -> bool {
        self.record_verification(region, at, |times| {
            times.fast_verified_at = times.fast_verified_at.max(Some(at));
        })
    }

    /// Close `region` until both tiers pass a check started after `at`.
    #[cfg(test)]
    pub(crate) fn suspend(&mut self, region: &str, at: TokioInstant) {
        let times = self.regions.entry(region.to_owned()).or_default();
        times.suspension.record(at);
    }

    fn reset_for_input_change(&mut self, region: &str, at: TokioInstant) {
        self.clear_region(region, at);
        if let Some(times) = self.regions.get_mut(region) {
            times.inputs_changed_at = Some(at);
        }
    }

    pub(crate) fn mark_full_verified(
        &mut self,
        region: &str,
        at: TokioInstant,
        selectors: &[String],
    ) -> bool {
        self.record_verification(region, at, |times| {
            if times.full_verified_at.is_none_or(|previous| at > previous) {
                times.full_verified_at = Some(at);
                times.full_verified_selectors = selectors.iter().cloned().collect();
            }
        })
    }

    /// Remove the region's evidence and return whether it was ever servable.
    fn clear_region(&mut self, region: &str, at: TokioInstant) -> bool {
        let times = self.regions.entry(region.to_owned()).or_default();
        // Keep the handle held by both running verification tasks.
        times.suspension.record(at);
        times.fast_verified_at = None;
        times.full_verified_at = None;
        times.full_verified_selectors.clear();
        std::mem::take(&mut times.admitted)
    }
}

fn is_fresh(verified_at: Option<TokioInstant>, now: TokioInstant, freshness: Duration) -> bool {
    verified_at.is_some_and(|verified_at| {
        now >= verified_at && now.duration_since(verified_at) < freshness
    })
}

/// Shared state for the fixed Bedrock Runtime adapter.
#[derive(Clone)]
pub struct BedrockRuntimeState {
    client: Client,
    mantle_client: Option<Client>,
    verification_credentials: Arc<BedrockCredentials>,
    shared: Arc<RwLock<RuntimeSharedState>>,
    refresh: BindingRefreshControl<RuntimeSharedState>,
    #[cfg(test)]
    test_upstream_url: Option<String>,
    #[cfg(test)]
    test_mantle_url: Option<String>,
    #[cfg(test)]
    test_clear_verification_after_request_preparation: bool,
}

impl BedrockRuntimeState {
    /// Build the fixed transport and registry refresher from measured network and AWS keys.
    ///
    /// # Errors
    /// Returns an error when the measured network is unsupported, either AWS key is
    /// missing or empty, or the fixed TLS client cannot be initialized.
    pub fn from_environment() -> Result<Self, &'static str> {
        let network = std::env::var("GM_NETWORK").map_err(|_| "missing measured GM_NETWORK")?;
        let registry_origin = registry_url_for_network(&network)
            .ok_or("GM_NETWORK must be exactly mainnet or testnet")?
            .to_owned();
        let access_key_id = std::env::var("BEDROCK_RUNTIME_ACCESS_KEY_ID")
            .map_err(|_| "missing Bedrock Runtime access key ID")?;
        let secret_access_key = std::env::var("BEDROCK_RUNTIME_SECRET_ACCESS_KEY")
            .map_err(|_| "missing Bedrock Runtime secret access key")?;
        if access_key_id.is_empty() || secret_access_key.is_empty() {
            return Err("Bedrock Runtime access key ID and secret must be non-empty");
        }
        let client = production_http_client_with_user_agent(BEDROCK_RUNTIME_USER_AGENT)?;
        let shared = Arc::new(RwLock::new(RuntimeSharedState::default()));
        let verification_credentials =
            Arc::new(BedrockCredentials::new(access_key_id, secret_access_key));
        let refresh = BindingRefreshControl::new(
            client.clone(),
            network,
            format!("{registry_origin}{BEDROCK_BINDINGS_PATH}"),
            shared.clone(),
        );
        Ok(Self {
            client,
            mantle_client: std::env::var("BEDROCK_API_KEY")
                .is_ok_and(|key| !key.is_empty())
                .then(crate::bedrock_mantle::mantle_loopback_client)
                .transpose()?,
            verification_credentials,
            shared,
            refresh,
            #[cfg(test)]
            test_upstream_url: None,
            #[cfg(test)]
            test_mantle_url: None,
            #[cfg(test)]
            test_clear_verification_after_request_preparation: false,
        })
    }

    #[cfg(test)]
    #[expect(
        clippy::expect_used,
        reason = "the test transport must fail immediately if its local builder breaks"
    )]
    fn for_test(upstream_url: &str, snapshot: BindingsSnapshot) -> Self {
        let verification_inputs =
            runtime_verification_inputs(snapshot.bindings.values()).expect("valid regional inputs");
        let client = Client::builder()
            .no_proxy()
            .http1_only()
            .pool_max_idle_per_host(0)
            .retry(reqwest::retry::never())
            .redirect(Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
            .expect("test HTTP client");
        let shared = Arc::new(RwLock::new(RuntimeSharedState {
            bindings: BindingCache::with_snapshot(snapshot, Instant::now()),
            verification_inputs,
            ..RuntimeSharedState::default()
        }));
        let refresh = BindingRefreshControl::new(
            client.clone(),
            "mainnet".to_owned(),
            format!("https://registry.saygm.com{BEDROCK_BINDINGS_PATH}"),
            shared.clone(),
        );
        Self {
            client,
            mantle_client: None,
            verification_credentials: Arc::new(BedrockCredentials::new("AKIDTEST", "test-secret")),
            shared,
            refresh,
            test_upstream_url: Some(upstream_url.to_owned()),
            test_mantle_url: None,
            test_clear_verification_after_request_preparation: false,
        }
    }

    #[cfg(test)]
    fn with_test_registry_url(mut self, url: &str) -> Self {
        self.refresh.set_registry_url(url);
        self
    }

    #[cfg(test)]
    fn with_test_mantle_url(mut self, url: &str) -> Self {
        self.mantle_client = crate::bedrock_mantle::mantle_loopback_client().ok();
        self.test_mantle_url = Some(url.to_owned());
        self
    }

    #[cfg(test)]
    async fn refresh_bindings(&self) -> Result<(), &'static str> {
        self.refresh.refresh_bindings().await
    }

    #[cfg(test)]
    async fn set_region_fresh(&self, region: &str, now: TokioInstant) {
        let selectors = self.selectors_for_region(region).await;
        let mut shared = self.shared.write().await;
        shared.verification_gate.mark_fast_verified(region, now);
        shared
            .verification_gate
            .mark_full_verified(region, now, &selectors);
    }

    pub(crate) fn verification_credentials(&self) -> Arc<BedrockCredentials> {
        Arc::clone(&self.verification_credentials)
    }

    pub(crate) async fn configure_verification_settings(
        &self,
        settings: BedrockVerificationSettings,
    ) {
        self.shared
            .write()
            .await
            .verification_gate
            .configure_freshness(settings);
    }

    pub(crate) async fn subscribe_to_binding_snapshots(&self) -> watch::Receiver<u64> {
        self.shared.read().await.snapshot_updates.subscribe()
    }

    /// Retire old gates against the same snapshot used to reconcile the workers.
    pub(crate) async fn reconcile_verification_regions(
        &self,
    ) -> BTreeMap<String, RegionVerificationInputs> {
        let mut shared = self.shared.write().await;
        let inputs = shared.verification_inputs.clone();
        shared
            .verification_gate
            .regions
            .retain(|region, _| inputs.contains_key(region));
        inputs
    }

    pub(crate) async fn verification_input_for_region(
        &self,
        region: &str,
    ) -> Option<RegionVerificationInputs> {
        self.shared
            .read()
            .await
            .verification_inputs
            .get(region)
            .cloned()
    }

    #[cfg(test)]
    pub(crate) async fn selectors_for_region(&self, region: &str) -> Vec<String> {
        self.verification_input_for_region(region)
            .await
            .map_or_else(Vec::new, |input| input.selectors)
    }

    pub(crate) async fn region_suspension(&self, region: &str) -> RegionSuspension {
        self.shared
            .write()
            .await
            .verification_gate
            .regions
            .entry(region.to_owned())
            .or_default()
            .suspension
            .clone()
    }

    #[cfg(test)]
    pub(crate) async fn mark_fast_verified(&self, region: &str, at: TokioInstant) {
        self.shared
            .write()
            .await
            .verification_gate
            .mark_fast_verified(region, at);
    }

    pub(crate) async fn mark_fast_verified_for_refresh(
        &self,
        region: &str,
        at: TokioInstant,
        refresh: &Notify,
    ) {
        if !self
            .shared
            .write()
            .await
            .verification_gate
            .mark_fast_verified(region, at)
        {
            refresh.notify_one();
        }
    }

    pub(crate) async fn mark_full_verified(
        &self,
        region: &str,
        at: TokioInstant,
        selectors: &[String],
        refresh: &Notify,
    ) {
        if !self
            .shared
            .write()
            .await
            .verification_gate
            .mark_full_verified(region, at, selectors)
        {
            refresh.notify_one();
        }
    }

    /// Close `region` and, when the current bindings name it, call `report`
    /// with whether the region had been admitted to serve.
    #[cfg(test)]
    pub(crate) async fn report_fatal_if_region_is_served(
        &self,
        region: &str,
        report: impl FnOnce(bool),
    ) {
        self.report_fatal_if_region_is_served_since(region, TokioInstant::now(), report)
            .await;
    }

    pub(crate) async fn report_fatal_if_region_is_served_since(
        &self,
        region: &str,
        started_at: TokioInstant,
        report: impl FnOnce(bool),
    ) {
        let mut shared = self.shared.write().await;
        // A temporary suspension invalidates successes, never a finding
        // for the active inputs. Only a registry change supersedes that work.
        if !shared.verification_inputs.contains_key(region)
            || shared
                .verification_gate
                .regions
                .get(region)
                .and_then(|times| times.inputs_changed_at)
                .is_some_and(|changed| started_at <= changed)
        {
            return;
        }
        report(
            shared
                .verification_gate
                .clear_region(region, TokioInstant::now()),
        );
    }

    pub(crate) fn start_binding_refresher(&self) {
        self.refresh.start_binding_refresher();
    }
}

/// Serve the fixed local Chat Completions and Messages routes.
///
/// # Errors
/// Returns an error if the server stops with an I/O failure.
pub async fn serve(listener: TcpListener, state: BedrockRuntimeState) -> Result<(), &'static str> {
    state.start_binding_refresher();
    let app = Router::new()
        .route(BEDROCK_RUNTIME_PATH, any(handle_request))
        .route(BEDROCK_RUNTIME_MESSAGES_PATH, any(handle_messages_request))
        .with_state(AppState(state));
    info!(
        bind = BEDROCK_RUNTIME_BIND_ADDR,
        "Bedrock Runtime adapter ready"
    );
    axum::serve(listener, app)
        .await
        .map_err(|_| "Bedrock Runtime adapter stopped")
}

#[derive(Clone)]
struct AppState(BedrockRuntimeState);

async fn handle_request(State(state): State<AppState>, request: Request<Body>) -> Response<Body> {
    match forward_request(state.0, request).await {
        Ok(response) => response,
        Err(error) => error.into_response(None),
    }
}

async fn handle_messages_request(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response<Body> {
    match forward_messages_request(state.0, request).await {
        Ok(response) => response,
        Err(error) => error.into_response(BedrockBindingEndpoint::Runtime),
    }
}

async fn forward_messages_request(
    state: BedrockRuntimeState,
    request: Request<Body>,
) -> Result<Response<Body>, crate::bedrock_mantle::Reject> {
    use crate::bedrock_mantle::validate_inbound_headers;

    if request.method() != Method::POST {
        return Err(crate::bedrock_mantle::Reject::Method);
    }
    if request
        .uri()
        .path_and_query()
        .map(axum::http::uri::PathAndQuery::as_str)
        != Some(BEDROCK_RUNTIME_MESSAGES_PATH)
    {
        return Err(crate::bedrock_mantle::Reject::Path);
    }
    let (requested_revision, anthropic_beta) = validate_inbound_headers(request.headers())?;
    let bytes = to_bytes(request.into_body(), MAX_REQUEST_BODY)
        .await
        .map_err(|_| crate::bedrock_mantle::Reject::BodyTooLarge)?;
    let crate::bedrock_mantle::PreparedRequestBody {
        model,
        stream_response,
        ..
    } = crate::bedrock_mantle::prepare_request_body(&bytes)?;

    let (binding, shared) = state
        .refresh
        .resolve_binding(&model, requested_revision)
        .await
        .map_err(crate::bedrock_mantle::Reject::from)?;
    if binding.provider != "anthropic" || binding.api_format != BedrockApiFormat::AnthropicMessages
    {
        return Err(crate::bedrock_mantle::Reject::UnsupportedModel);
    }
    if binding.endpoint == BedrockBindingEndpoint::Mantle {
        drop(shared);
        return proxy_to_mantle(&state, &binding, &bytes, anthropic_beta.as_ref()).await;
    }
    if !binding_verification_is_current(&binding, &shared.verification_gate, TokioInstant::now()) {
        return Err(crate::bedrock_mantle::Reject::BindingsUnavailable);
    }
    let upstream_body = rewrite_model(&bytes, &binding.upstream_model)
        .map_err(|_| crate::bedrock_mantle::Reject::InvalidBody)?;
    let accept = if stream_response {
        "text/event-stream"
    } else {
        "application/json"
    };
    let upstream_request = build_messages_upstream_request(
        &state,
        &binding,
        accept,
        &upstream_body,
        anthropic_beta.as_ref(),
    )
    .map_err(|_| crate::bedrock_mantle::Reject::Upstream)?;
    drop(shared);

    if !recheck_binding(&state, &model, requested_revision, &binding)
        .await
        .map_err(crate::bedrock_mantle::Reject::from)?
    {
        return Err(crate::bedrock_mantle::Reject::BindingsUnavailable);
    }

    let upstream = state
        .client
        .execute(upstream_request)
        .await
        .map_err(|_| crate::bedrock_mantle::Reject::UpstreamTransport)?;
    crate::bedrock_mantle::finish_anthropic_response(
        upstream,
        crate::bedrock_mantle::ResponseIdentity {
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

async fn proxy_to_mantle(
    state: &BedrockRuntimeState,
    binding: &ModelBinding,
    body: &[u8],
    anthropic_beta: Option<&HeaderValue>,
) -> Result<Response<Body>, crate::bedrock_mantle::Reject> {
    use crate::bedrock_mantle::{
        response_with_binding_revision, ANTHROPIC_VERSION, EXACT_CANONICAL_NO_REPLAY_POLICY,
        EXECUTION_POLICY_HEADER,
    };

    let default_url = format!(
        "http://{}/v1/messages",
        crate::bedrock_mantle::BEDROCK_MANTLE_BIND_ADDR
    );
    #[cfg(test)]
    let url = state.test_mantle_url.clone().unwrap_or(default_url);
    #[cfg(not(test))]
    let url = default_url;
    let mut request = state
        .mantle_client
        .as_ref()
        .ok_or(crate::bedrock_mantle::Reject::BindingsUnavailable)?
        .post(url)
        .header(CONTENT_TYPE, "application/json")
        .header(EXECUTION_POLICY_HEADER, EXACT_CANONICAL_NO_REPLAY_POLICY)
        .header(MODEL_BINDING_REVISION_HEADER, binding.revision.to_string())
        .header("anthropic-version", ANTHROPIC_VERSION);
    if let Some(value) = anthropic_beta {
        request = request.header("anthropic-beta", value.clone());
    }
    let response = request
        .body(body.to_vec())
        .send()
        .await
        .map_err(|_| crate::bedrock_mantle::Reject::UpstreamTransport)?;
    let status = response.status();
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/json")
        .to_owned();
    let retry_after = response.headers().get(RETRY_AFTER).cloned();
    let source = response.bytes_stream().map(|result| {
        result
            .map_err(|_| io::Error::new(io::ErrorKind::ConnectionReset, "Mantle proxy interrupted"))
    });
    let mut proxied = response_with_binding_revision(
        status,
        "application/json",
        Body::from_stream(source),
        binding.revision,
    );
    if let Ok(value) = HeaderValue::from_str(&content_type) {
        proxied.headers_mut().insert(CONTENT_TYPE, value);
    }
    if let Some(value) = retry_after {
        proxied.headers_mut().insert(RETRY_AFTER, value);
    }
    Ok(proxied)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reject {
    Method,
    Path,
    Header,
    BodyTooLarge,
    InvalidBody,
    UnsupportedModel,
    BindingRevision,
    BindingsUnavailable,
    VerificationNotCurrent,
    Upstream,
    UpstreamTransport,
    UpstreamHttp(u16),
    UpstreamThrottled { retry_after_secs: Option<u32> },
    UpstreamUnauthorized,
    UpstreamForbidden,
    UpstreamInvalidRequest { prompt_too_long: bool },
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
    fn public_error(self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::Method => (
                StatusCode::METHOD_NOT_ALLOWED,
                "invalid_request_error",
                "Bedrock Chat Completions requires POST",
            ),
            Self::Path => (
                StatusCode::NOT_FOUND,
                "invalid_request_error",
                "Bedrock Chat Completions path or query is not allowed",
            ),
            Self::Header => (
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "Bedrock Chat Completions headers are invalid",
            ),
            Self::BodyTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "invalid_request_error",
                "Bedrock Chat Completions body exceeds the adapter limit",
            ),
            Self::InvalidBody => (
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "Bedrock Chat Completions body is invalid",
            ),
            Self::UnsupportedModel => (
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "Bedrock model is not currently approved",
            ),
            Self::BindingRevision => (
                StatusCode::CONFLICT,
                "invalid_request_error",
                "Bedrock model binding revision is stale or invalid",
            ),
            Self::BindingsUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "api_error",
                "Bedrock model bindings are unavailable or stale",
            ),
            Self::VerificationNotCurrent => (
                StatusCode::SERVICE_UNAVAILABLE,
                "api_error",
                "Bedrock account verification is not current",
            ),
            Self::UpstreamThrottled { .. } => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_error",
                "Bedrock Runtime throttled the request",
            ),
            Self::UpstreamUnauthorized => (
                StatusCode::UNAUTHORIZED,
                "authentication_error",
                "Bedrock Runtime rejected the worker credential (invalid_api_key)",
            ),
            Self::UpstreamForbidden => (
                StatusCode::FORBIDDEN,
                "permission_error",
                "Bedrock Runtime denied the worker credential access (invalid_api_key)",
            ),
            Self::UpstreamInvalidRequest {
                prompt_too_long: true,
            } => (
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "Bedrock Runtime rejected the request: prompt is too long",
            ),
            Self::UpstreamInvalidRequest {
                prompt_too_long: false,
            } => (
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "Bedrock Runtime rejected the request as invalid",
            ),
            Self::UpstreamTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "request_too_large",
                "Bedrock Runtime rejected the request size",
            ),
            Self::Upstream
            | Self::UpstreamTransport
            | Self::UpstreamHttp(_)
            | Self::ModelIdentityMismatch => (
                StatusCode::BAD_GATEWAY,
                "api_error",
                "Bedrock Runtime request failed",
            ),
        }
    }

    fn into_response(self, binding_revision: Option<u64>) -> Response<Body> {
        let (status, error_type, message) = self.public_error();
        let body = serde_json::json!({
            "error": {"message": message, "type": error_type, "code": Value::Null}
        })
        .to_string();
        let body = Body::from(body);
        let mut response = match binding_revision {
            Some(revision) => {
                response_with_binding_revision(status, "application/json", body, revision)
            }
            None => mantle_response(status, "application/json", body),
        };
        if let Self::UpstreamThrottled {
            retry_after_secs: Some(seconds),
        } = self
        {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(seconds));
        }
        if let Self::UpstreamHttp(status) = self {
            tracing::warn!(upstream_status = status, "Bedrock Runtime request rejected");
        }
        response
    }
}

fn prepare_request_body(
    bytes: &[u8],
) -> Result<crate::bedrock_mantle::PreparedRequestBody, Reject> {
    let prepared =
        crate::bedrock_mantle::prepare_request_body(bytes).map_err(|_| Reject::InvalidBody)?;
    let fields = &prepared.fields;
    if fields.contains_key("metadata")
        || fields
            .get("store")
            .is_some_and(|store| *store != Value::Bool(false))
        || fields.get("service_tier").is_some_and(|service_tier| {
            !service_tier.is_null() && !matches!(service_tier.as_str(), Some("auto" | "default"))
        })
    {
        return Err(Reject::InvalidBody);
    }
    Ok(prepared)
}

fn binding_verification_is_current(
    binding: &ModelBinding,
    gate: &VerificationGate,
    now: TokioInstant,
) -> bool {
    binding
        .verify_regions
        .iter()
        .all(|region| gate.region_is_fresh_for_selector(region, &binding.upstream_model, now))
}

async fn recheck_binding(
    state: &BedrockRuntimeState,
    model: &str,
    requested_revision: u64,
    binding: &ModelBinding,
) -> Result<bool, BindingLookupFailure> {
    let shared = state.shared.read().await;
    let current = shared
        .bindings
        .current_binding(model, requested_revision, Instant::now())
        .into_result::<BindingLookupFailure>()?;
    if current != *binding {
        return Err(BindingLookupFailure::RevisionMismatch);
    }
    Ok(binding_verification_is_current(
        &current,
        &shared.verification_gate,
        TokioInstant::now(),
    ))
}

async fn forward_request(
    state: BedrockRuntimeState,
    request: Request<Body>,
) -> Result<Response<Body>, Reject> {
    if request.method() != Method::POST {
        return Err(Reject::Method);
    }
    if request
        .uri()
        .path_and_query()
        .map(axum::http::uri::PathAndQuery::as_str)
        != Some(BEDROCK_RUNTIME_PATH)
    {
        return Err(Reject::Path);
    }
    let requested_revision = validate_execution_headers(request.headers()).ok_or(Reject::Header)?;
    let bytes = to_bytes(request.into_body(), MAX_REQUEST_BODY)
        .await
        .map_err(|_| Reject::BodyTooLarge)?;
    let crate::bedrock_mantle::PreparedRequestBody {
        model,
        stream_response: streaming,
        ..
    } = prepare_request_body(&bytes)?;
    let (binding, shared) = state
        .refresh
        .resolve_binding(&model, requested_revision)
        .await
        .map_err(Reject::from)?;
    if binding.provider != "amazon" || binding.api_format != BedrockApiFormat::OpenAiChat {
        return Err(Reject::UnsupportedModel);
    }
    if !binding_verification_is_current(&binding, &shared.verification_gate, TokioInstant::now()) {
        return Ok(Reject::VerificationNotCurrent.into_response(Some(binding.revision)));
    }
    let upstream_body = rewrite_raw_fields(&bytes, |fields| {
        let model = to_raw_value(&binding.upstream_model)?;
        fields.insert("model".to_owned(), model);
        if streaming {
            let mut options: BTreeMap<String, Box<RawValue>> = match fields.get("stream_options") {
                Some(raw) if raw.get() != "null" => serde_json::from_str(raw.get())?,
                _ => BTreeMap::new(),
            };
            options.insert("include_usage".to_owned(), to_raw_value(&true)?);
            fields.insert("stream_options".to_owned(), to_raw_value(&options)?);
        }
        Ok(())
    });
    let Ok(upstream_body) = upstream_body else {
        return Ok(Reject::InvalidBody.into_response(Some(binding.revision)));
    };
    let accept = if streaming {
        "text/event-stream"
    } else {
        "application/json"
    };
    let upstream_request = match build_upstream_request(&state, &binding, accept, &upstream_body) {
        Ok(request) => request,
        Err(error) => return Ok(error.into_response(Some(binding.revision))),
    };
    drop(shared);
    #[cfg(test)]
    if state.test_clear_verification_after_request_preparation {
        state.shared.write().await.verification_gate = VerificationGate::default();
    }
    if !recheck_binding(&state, &model, requested_revision, &binding)
        .await
        .map_err(Reject::from)?
    {
        return Ok(Reject::VerificationNotCurrent.into_response(Some(binding.revision)));
    }
    let Ok(upstream) = state.client.execute(upstream_request).await else {
        return Ok(Reject::UpstreamTransport.into_response(Some(binding.revision)));
    };
    match finish_upstream_response(upstream, &binding, streaming).await {
        Ok(response) => Ok(response),
        Err(error) => Ok(error.into_response(Some(binding.revision))),
    }
}

fn build_upstream_request(
    state: &BedrockRuntimeState,
    binding: &ModelBinding,
    accept: &str,
    body: &[u8],
) -> Result<reqwest::Request, Reject> {
    build_signed_request(
        state,
        &binding.region,
        SignedRequestParts {
            url: upstream_url(state, &binding.region, BEDROCK_RUNTIME_UPSTREAM_PATH)?,
            accept,
            extra_headers: &[],
        },
        body,
    )
}

fn authenticate_runtime_request(
    state: &BedrockRuntimeState,
    url: &Url,
    region: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<Vec<(String, String)>, Reject> {
    sign_request_with_payload_checksum(&SigningRequest {
        access_key_id: state.verification_credentials.access_key_id(),
        secret_access_key: state.verification_credentials.secret_access_key(),
        method: "POST",
        uri: url.as_str(),
        headers,
        body,
        region,
        service: "bedrock",
        time: SystemTime::now(),
    })
    .map_err(|_| Reject::Upstream)
}

fn build_messages_upstream_request(
    state: &BedrockRuntimeState,
    binding: &ModelBinding,
    accept: &str,
    body: &[u8],
    anthropic_beta: Option<&HeaderValue>,
) -> Result<reqwest::Request, Reject> {
    let mut extra_headers = vec![(
        "anthropic-version".to_owned(),
        crate::bedrock_mantle::ANTHROPIC_VERSION.to_owned(),
    )];
    if let Some(value) = anthropic_beta {
        extra_headers.push((
            "anthropic-beta".to_owned(),
            value.to_str().map_err(|_| Reject::Upstream)?.to_owned(),
        ));
    }
    build_signed_request(
        state,
        &binding.region,
        SignedRequestParts {
            url: upstream_url(
                state,
                &binding.region,
                BEDROCK_RUNTIME_MESSAGES_UPSTREAM_PATH,
            )?,
            accept,
            extra_headers: &extra_headers,
        },
        body,
    )
}

struct SignedRequestParts<'a> {
    url: Url,
    accept: &'a str,
    extra_headers: &'a [(String, String)],
}

fn build_signed_request(
    state: &BedrockRuntimeState,
    region: &str,
    parts: SignedRequestParts<'_>,
    body: &[u8],
) -> Result<reqwest::Request, Reject> {
    let host = parts.url.host_str().ok_or(Reject::Upstream)?;
    let host = match parts.url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let mut headers = vec![
        ("host".to_owned(), host),
        ("content-type".to_owned(), "application/json".to_owned()),
        ("accept".to_owned(), parts.accept.to_owned()),
    ];
    headers.extend(parts.extra_headers.iter().cloned());
    headers.push((
        "user-agent".to_owned(),
        BEDROCK_RUNTIME_USER_AGENT.to_owned(),
    ));
    let signed_headers = authenticate_runtime_request(state, &parts.url, region, &headers, body)?;
    let mut request = state.client.post(parts.url);
    for (name, value) in signed_headers {
        let name =
            axum::http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| Reject::Upstream)?;
        let value = HeaderValue::from_str(&value).map_err(|_| Reject::Upstream)?;
        request = request.header(name, value);
    }
    request
        .body(body.to_vec())
        .build()
        .map_err(|_| Reject::Upstream)
}

fn upstream_url(state: &BedrockRuntimeState, region: &str, path: &str) -> Result<Url, Reject> {
    #[cfg(test)]
    if let Some(url) = state.test_upstream_url.as_deref() {
        return Url::parse(url).map_err(|_| Reject::Upstream);
    }
    #[cfg(not(test))]
    let _ = state;
    runtime_url(region, path)
}

fn runtime_url(region: &str, path: &str) -> Result<Url, Reject> {
    if !valid_region(region) {
        return Err(Reject::Upstream);
    }
    Url::parse(&format!(
        "https://bedrock-runtime.{region}.amazonaws.com{path}"
    ))
    .map_err(|_| Reject::Upstream)
}

async fn finish_upstream_response(
    upstream: reqwest::Response,
    binding: &ModelBinding,
    streaming: bool,
) -> Result<Response<Body>, Reject> {
    if upstream.status() != StatusCode::OK {
        return Err(upstream_rejection(upstream).await);
    }
    if streaming {
        finish_streaming_response(upstream, binding).await
    } else {
        finish_json_response(upstream, binding).await
    }
}

async fn finish_json_response(
    upstream: reqwest::Response,
    binding: &ModelBinding,
) -> Result<Response<Body>, Reject> {
    if !response_has_content_type(&upstream, "application/json") {
        return Err(Reject::Upstream);
    }
    let bytes = read_bounded_body(upstream, MAX_RESPONSE_BODY).await?;
    let body = canonicalize_chat_response(&bytes, &binding.response_model, &binding.model)?;
    Ok(response_with_binding_revision(
        StatusCode::OK,
        "application/json",
        Body::from(body),
        binding.revision,
    ))
}

async fn finish_streaming_response(
    upstream: reqwest::Response,
    binding: &ModelBinding,
) -> Result<Response<Body>, Reject> {
    if !response_has_content_type(&upstream, "text/event-stream") {
        return Err(Reject::Upstream);
    }
    let source = upstream
        .bytes_stream()
        .map(|result| {
            result
                .map_err(|_| io::Error::new(io::ErrorKind::ConnectionReset, "upstream interrupted"))
        })
        .boxed();
    let mut usage = StreamUsage::default();
    let (first, pending, source) =
        prime_chat_stream(source, &binding.response_model, &binding.model, &mut usage).await?;
    let rewritten = transform_chat_stream(
        source,
        pending,
        binding.response_model.clone(),
        binding.model.clone(),
        usage,
    );
    let body = Body::from_stream(
        stream::once(async move { Ok::<Bytes, io::Error>(first) })
            .chain(rewritten)
            .boxed(),
    );
    Ok(response_with_binding_revision(
        StatusCode::OK,
        "text/event-stream",
        body,
        binding.revision,
    ))
}

fn canonicalize_chat_response(
    bytes: &[u8],
    expected_model: &str,
    canonical_model: &str,
) -> Result<Vec<u8>, Reject> {
    let value = parse_unique_json(bytes).map_err(|_| Reject::Upstream)?;
    let object = value.as_object().ok_or(Reject::Upstream)?;
    if object.get("model").and_then(Value::as_str) != Some(expected_model) {
        return Err(Reject::ModelIdentityMismatch);
    }
    check_chat_result(object)?.ok_or(Reject::Upstream)?;
    rewrite_model(bytes, canonical_model).map_err(|_| Reject::Upstream)
}

async fn upstream_rejection(upstream: reqwest::Response) -> Reject {
    match upstream.status() {
        StatusCode::TOO_MANY_REQUESTS => Reject::UpstreamThrottled {
            retry_after_secs: retry_after_secs(upstream.headers()),
        },
        StatusCode::UNAUTHORIZED => Reject::UpstreamUnauthorized,
        StatusCode::FORBIDDEN => Reject::UpstreamForbidden,
        StatusCode::BAD_REQUEST => {
            let prompt_too_long =
                tokio::time::timeout(ERROR_BODY_WAIT, read_bounded_body(upstream, MAX_ERROR_BODY))
                    .await
                    .is_ok_and(|body| body.is_ok_and(|body| signals_prompt_too_long(&body)));
            Reject::UpstreamInvalidRequest { prompt_too_long }
        }
        StatusCode::PAYLOAD_TOO_LARGE => Reject::UpstreamTooLarge,
        status => Reject::UpstreamHttp(status.as_u16()),
    }
}

#[derive(Default)]
struct StreamUsage {
    previous: Counts,
    current: bool,
}

async fn prime_chat_stream(
    mut source: BoxBodyStream,
    expected_model: &str,
    canonical_model: &str,
    usage: &mut StreamUsage,
) -> Result<(Bytes, BytesMut, BoxBodyStream), Reject> {
    let mut output = Vec::new();
    let mut framer = SseFramer::new(MAX_STREAM_FRAME);
    let mut preamble_bytes = 0usize;
    loop {
        while let Some(frame) = framer.next_frame().map_err(|_| Reject::Upstream)? {
            if frame.start == frame.end {
                preamble_bytes = preamble_bytes.saturating_add(frame.consumed);
                if preamble_bytes > MAX_STREAM_PREAMBLE {
                    return Err(Reject::Upstream);
                }
                output.extend_from_slice(&framer.take(frame.consumed));
                continue;
            }
            let rewritten = rewrite_chat_sse_frame(
                &framer.buffer()[frame.start..frame.end],
                expected_model,
                canonical_model,
                usage,
            )?;
            match rewritten {
                ChatSseFrame::Done | ChatSseFrame::ObjectWithoutModel(_) => {
                    return Err(Reject::Upstream)
                }
                ChatSseFrame::Other => {
                    preamble_bytes = preamble_bytes.saturating_add(frame.consumed);
                    if preamble_bytes > MAX_STREAM_PREAMBLE {
                        return Err(Reject::Upstream);
                    }
                    let consumed = framer.take(frame.consumed);
                    output.extend_from_slice(&consumed);
                }
                ChatSseFrame::Model(rewritten) => {
                    if preamble_bytes.saturating_add(frame.start) > MAX_STREAM_PREAMBLE {
                        return Err(Reject::Upstream);
                    }
                    output.extend_from_slice(&splice_frame(&rewritten, framer.buffer(), frame));
                    framer.take(frame.consumed);
                    return Ok((Bytes::from(output), framer.into_buffer(), source));
                }
            }
        }
        let Some(chunk) = source.next().await else {
            return Err(Reject::Upstream);
        };
        let chunk = chunk.map_err(|_| Reject::UpstreamTransport)?;
        framer.push(&chunk);
    }
}

enum ChatSseFrame {
    Other,
    ObjectWithoutModel(Option<Vec<u8>>),
    Model(Vec<u8>),
    Done,
}

fn splice_frame(frame: &[u8], original: &[u8], bounds: SseFrame) -> Bytes {
    let capacity = bounds.start + frame.len() + bounds.consumed - bounds.end;
    let mut output = BytesMut::with_capacity(capacity);
    output.extend_from_slice(&original[..bounds.start]);
    output.extend_from_slice(frame);
    output.extend_from_slice(&original[bounds.end..bounds.consumed]);
    output.freeze()
}

fn check_chat_result(object: &Map<String, Value>) -> Result<Option<Counts>, Reject> {
    if is_upstream_error(object) {
        return Err(Reject::Upstream);
    }
    match object.get("usage") {
        None | Some(Value::Null) => Ok(None),
        Some(usage) => require_billable(usage)
            .map(Some)
            .map_err(|_| Reject::Upstream),
    }
}

fn rewrite_chat_sse_frame(
    frame: &[u8],
    expected_model: &str,
    canonical_model: &str,
    usage: &mut StreamUsage,
) -> Result<ChatSseFrame, Reject> {
    let Some((start, end)) = data_payload_range(frame)? else {
        return Ok(ChatSseFrame::Other);
    };
    let data = &frame[start..end];
    if data == b"[DONE]" {
        if !usage.current {
            return Err(Reject::Upstream);
        }
        return Ok(ChatSseFrame::Done);
    }
    if data.is_empty() {
        return Ok(ChatSseFrame::Other);
    }
    let value = parse_unique_json(data).map_err(|_| Reject::Upstream)?;
    let object = value.as_object().ok_or(Reject::Upstream)?;
    // A delta without usage needs a later report, but does not reset the
    // cumulative counts already reported for this completion.
    if let Some(counts) = check_chat_result(object)? {
        usage
            .previous
            .advance(counts)
            .map_err(|_| Reject::Upstream)?;
        usage.current = true;
    } else {
        usage.current = false;
    }
    // The gateway treats the presence of an error key as terminal, even
    // when null. check_chat_result has already refused non-null errors.
    let has_model = object.contains_key("model");
    if has_model && object.get("model").and_then(Value::as_str) != Some(expected_model) {
        return Err(Reject::ModelIdentityMismatch);
    }
    if !has_model && !object.contains_key("error") {
        return Ok(ChatSseFrame::ObjectWithoutModel(None));
    }
    let rewritten = rewrite_raw_fields(data, |fields| {
        fields.remove("error");
        if has_model {
            let model = to_raw_value(canonical_model)?;
            fields.insert("model".to_owned(), model);
        }
        Ok(())
    })
    .map_err(|_| Reject::Upstream)?;
    let mut output = Vec::with_capacity(frame.len() - data.len() + rewritten.len());
    output.extend_from_slice(&frame[..start]);
    output.extend_from_slice(&rewritten);
    output.extend_from_slice(&frame[end..]);
    Ok(if has_model {
        ChatSseFrame::Model(output)
    } else {
        ChatSseFrame::ObjectWithoutModel(Some(output))
    })
}

fn data_payload_range(frame: &[u8]) -> Result<Option<(usize, usize)>, Reject> {
    let mut found = None;
    for (offset, line) in runtime_sse_lines(frame)? {
        if line.is_empty()
            || line.starts_with(':')
            || line.starts_with("id:")
            || line.starts_with("retry:")
        {
            continue;
        }
        if let Some(event) = line.strip_prefix("event:") {
            if event.trim() == "error" {
                return Err(Reject::Upstream);
            }
            continue;
        }
        let data = line.strip_prefix("data:").ok_or(Reject::Upstream)?;
        let data = data.strip_prefix(' ').unwrap_or(data);
        let end = offset + line.len();
        if found.replace((end - data.len(), end)).is_some() {
            return Err(Reject::Upstream);
        }
    }
    Ok(found)
}

fn runtime_sse_lines(frame: &[u8]) -> Result<impl Iterator<Item = (usize, &str)>, Reject> {
    let text = std::str::from_utf8(frame).map_err(|_| Reject::Upstream)?;
    if text.lines().any(|line| line.contains('\r')) {
        return Err(Reject::Upstream);
    }
    Ok(text.split_inclusive('\n').scan(0, |offset, raw| {
        let start = *offset;
        *offset += raw.len();
        Some((start, raw.trim_end_matches(['\r', '\n'])))
    }))
}

struct ChatStreamState {
    source: BoxBodyStream,
    framer: SseFramer,
    expected_model: String,
    canonical_model: String,
    usage: StreamUsage,
    finished: bool,
}

fn transform_chat_stream(
    source: BoxBodyStream,
    buffer: BytesMut,
    expected_model: String,
    canonical_model: String,
    usage: StreamUsage,
) -> BoxBodyStream {
    stream::unfold(
        ChatStreamState {
            source,
            framer: SseFramer::with_buffer(buffer, MAX_STREAM_FRAME),
            expected_model,
            canonical_model,
            usage,
            finished: false,
        },
        |mut state| async move {
            if state.finished {
                return None;
            }
            loop {
                if let Some(frame) = match state.framer.next_frame() {
                    Ok(frame) => frame,
                    Err(_) => {
                        return Some(failed_chat_stream(state, invalid_stream_error()));
                    }
                } {
                    if frame.start == frame.end {
                        let output = state.framer.take(frame.consumed);
                        return Some((Ok(output), state));
                    }
                    let Ok(rewritten) = rewrite_chat_sse_frame(
                        &state.framer.buffer()[frame.start..frame.end],
                        &state.expected_model,
                        &state.canonical_model,
                        &mut state.usage,
                    ) else {
                        return Some(failed_chat_stream(state, invalid_stream_error()));
                    };
                    let output = match rewritten {
                        ChatSseFrame::Done => {
                            let output = state.framer.take(frame.consumed);
                            if !is_blank_sse(state.framer.buffer()) {
                                return Some(failed_chat_stream(state, invalid_stream_error()));
                            }
                            while let Some(chunk) = state.source.next().await {
                                let chunk = match chunk {
                                    Ok(chunk) => chunk,
                                    Err(error) => {
                                        return Some(failed_chat_stream(state, error));
                                    }
                                };
                                if !is_blank_sse(&chunk) {
                                    return Some(failed_chat_stream(state, invalid_stream_error()));
                                }
                            }
                            state.finished = true;
                            return Some((Ok(output), state));
                        }
                        ChatSseFrame::Other | ChatSseFrame::ObjectWithoutModel(None) => {
                            state.framer.take(frame.consumed)
                        }
                        ChatSseFrame::Model(rewritten)
                        | ChatSseFrame::ObjectWithoutModel(Some(rewritten)) => {
                            let output = splice_frame(&rewritten, state.framer.buffer(), frame);
                            state.framer.take(frame.consumed);
                            output
                        }
                    };
                    return Some((Ok(output), state));
                }
                match state.source.next().await {
                    Some(Ok(chunk)) => state.framer.push(&chunk),
                    Some(Err(_)) => {
                        return Some(failed_chat_stream(
                            state,
                            io::Error::new(io::ErrorKind::ConnectionReset, "upstream interrupted"),
                        ));
                    }
                    None => {
                        return Some(failed_chat_stream(
                            state,
                            io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "stream ended without a done frame",
                            ),
                        ));
                    }
                }
            }
        },
    )
    .boxed()
}

fn failed_chat_stream(
    mut state: ChatStreamState,
    error: io::Error,
) -> (Result<Bytes, io::Error>, ChatStreamState) {
    state.finished = true;
    (Err(error), state)
}

fn invalid_stream_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Bedrock Runtime stream")
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "fixed local fixtures must fail hard when a test assumption is broken"
)]
mod tests {
    use super::*;
    use crate::bedrock_bindings::BINDINGS_FRESHNESS_TTL;
    use crate::bedrock_mantle::{EXACT_CANONICAL_NO_REPLAY_POLICY, EXECUTION_POLICY_HEADER};
    use crate::test_support::capture_log;
    use axum::{body::to_bytes, http::HeaderMap};
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::oneshot,
    };
    use wiremock::{matchers::method, matchers::path, Mock, MockServer, ResponseTemplate};

    type HeaderMutation = fn(&mut HeaderMap);

    const MODEL: &str = "sample-model";
    const SELECTOR: &str = "global.amazon.sample-model";
    const RESPONSE_MODEL: &str = "raw-bedrock-model";
    const REGION: &str = "us-east-2";
    const REVISION: &str = "41";
    const ANTHROPIC_MODEL: &str = "claude-haiku-5-5";
    const ANTHROPIC_SELECTOR: &str = "us.anthropic.claude-haiku-5-5";
    const ANTHROPIC_RESPONSE_MODEL: &str = "raw-anthropic-haiku-5-5";
    const ANTHROPIC_REVISION: &str = "42";

    fn runtime_row_for(
        model: &str,
        selector: &str,
        response_model: &str,
        region: &str,
        revision: u64,
    ) -> Value {
        json!({
            "provider": "amazon",
            "model": model,
            "endpoint": "runtime",
            "api_format": "openai_chat",
            "upstream_model": selector,
            "response_model": response_model,
            "region": region,
            "verify_regions": [region],
            "revision": revision,
            "retention_modes": ["none"],
        })
    }

    fn runtime_row() -> Value {
        runtime_row_with(MODEL, SELECTOR, 41)
    }

    fn runtime_row_with(model: &str, selector: &str, revision: u64) -> Value {
        runtime_row_for(model, selector, RESPONSE_MODEL, REGION, revision)
    }

    fn retention_row(model: &str, selector: &str, modes: &[&str], revision: u64) -> Value {
        let mut row = runtime_row_with(model, selector, revision);
        row["retention_modes"] = json!(modes);
        row
    }

    fn runtime_anthropic_format_row() -> Value {
        let mut row = runtime_row_for(
            "runtime-anthropic-format",
            ANTHROPIC_SELECTOR,
            "another-echo",
            "us-east-1",
            40,
        );
        row["provider"] = json!("anthropic");
        row["api_format"] = json!("anthropic_messages");
        row
    }

    fn anthropic_runtime_row() -> Value {
        let mut row = runtime_row_for(
            ANTHROPIC_MODEL,
            ANTHROPIC_SELECTOR,
            ANTHROPIC_RESPONSE_MODEL,
            "us-east-1",
            42,
        );
        row["provider"] = json!("anthropic");
        row["api_format"] = json!("anthropic_messages");
        row["retention_modes"] = json!(["aws_review"]);
        row
    }

    fn anthropic_mantle_row() -> Value {
        json!({
            "provider": "anthropic",
            "model": ANTHROPIC_MODEL,
            "endpoint": "mantle",
            "api_format": "anthropic_messages",
            "upstream_model": "anthropic.claude-fable-5-2",
            "response_model": "us.anthropic.claude-fable-5-2",
            "region": "us-east-1",
            "verify_regions": ["us-east-1"],
            "revision": 42,
        })
    }

    fn mantle_row(model: &str, selector: &str, response_model: &str, revision: u64) -> Value {
        json!({
            "provider": "anthropic",
            "model": model,
            "endpoint": "mantle",
            "api_format": "anthropic_messages",
            "upstream_model": selector,
            "response_model": response_model,
            "region": "us-east-1",
            "verify_regions": ["us-east-1"],
            "revision": revision,
        })
    }

    fn payload(rows: Vec<Value>) -> Value {
        let revision = rows
            .iter()
            .filter_map(|row| row.get("revision").and_then(Value::as_u64))
            .max()
            .unwrap_or(0);
        let bindings = rows.into_iter().collect::<Vec<_>>();
        json!({
            "schema_version": 2,
            "network": "mainnet",
            "revision": revision,
            "bindings": bindings,
        })
    }

    fn snapshot(rows: Vec<Value>) -> BindingsSnapshot {
        parse_bindings_payload(&payload(rows).to_string().into_bytes(), "mainnet")
            .expect("valid v2 binding snapshot")
    }

    async fn cached_fetched_at(state: &BedrockRuntimeState) -> Instant {
        state
            .shared
            .read()
            .await
            .bindings
            .current
            .as_ref()
            .expect("cached snapshot")
            .fetched_at
    }

    async fn expire_cached_snapshot(state: &BedrockRuntimeState) -> Instant {
        let expired_at = Instant::now()
            .checked_sub(BINDINGS_FRESHNESS_TTL + Duration::from_secs(1))
            .expect("past cache timestamp");
        state
            .shared
            .write()
            .await
            .bindings
            .current
            .as_mut()
            .expect("cached snapshot")
            .fetched_at = expired_at;
        expired_at
    }

    async fn apply_rows(state: &BedrockRuntimeState, rows: Vec<Value>) -> Result<(), &'static str> {
        state
            .shared
            .write()
            .await
            .apply_snapshot(snapshot(rows), Instant::now())
    }

    fn request(body: &str, revision: &str) -> Request<Body> {
        base_request(BEDROCK_RUNTIME_PATH, body, revision)
    }

    fn messages_request(body: &str, revision: &str) -> Request<Body> {
        let mut request = base_request(BEDROCK_RUNTIME_MESSAGES_PATH, body, revision);
        request.headers_mut().insert(
            "anthropic-version",
            HeaderValue::from_static(crate::bedrock_mantle::ANTHROPIC_VERSION),
        );
        request.headers_mut().insert(
            "anthropic-beta",
            HeaderValue::from_static("prompt-caching-2024-07-31"),
        );
        request
    }

    fn base_request(path: &str, body: &str, revision: &str) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header(EXECUTION_POLICY_HEADER, EXACT_CANONICAL_NO_REPLAY_POLICY)
            .header(MODEL_BINDING_REVISION_HEADER, revision)
            .body(Body::from(body.to_owned()))
            .expect("valid adapter request")
    }

    async fn run_request(state: BedrockRuntimeState, request: Request<Body>) -> Response<Body> {
        forward_request(state, request)
            .await
            .unwrap_or_else(|reject| reject.into_response(None))
    }

    async fn chat_status(state: BedrockRuntimeState, model: &str, revision: &str) -> StatusCode {
        run_request(
            state,
            request(&json!({"model":model}).to_string(), revision),
        )
        .await
        .status()
    }

    async fn assert_no_upstream(server: &MockServer) {
        assert!(server
            .received_requests()
            .await
            .expect("recorded upstream requests")
            .is_empty());
    }

    async fn run_messages_request(
        state: BedrockRuntimeState,
        request: Request<Body>,
    ) -> Response<Body> {
        handle_messages_request(State(AppState(state)), request).await
    }

    fn test_state(server: &MockServer, rows: Vec<Value>) -> BedrockRuntimeState {
        let upstream = format!("{}{BEDROCK_RUNTIME_UPSTREAM_PATH}", server.uri());
        BedrockRuntimeState::for_test(&upstream, snapshot(rows))
    }

    fn messages_test_state(server: &MockServer, rows: Vec<Value>) -> BedrockRuntimeState {
        let upstream = format!("{}{BEDROCK_RUNTIME_MESSAGES_UPSTREAM_PATH}", server.uri());
        BedrockRuntimeState::for_test(&upstream, snapshot(rows))
    }

    async fn send_haiku(upstream: &MockServer, stream: Option<bool>) -> Response<Body> {
        let mut body = json!({
            "model": ANTHROPIC_MODEL,
            "max_tokens": 3,
            "messages": [{"role": "user", "content": "hello"}],
        });
        if let Some(stream) = stream {
            body["stream"] = json!(stream);
        }
        let state = messages_test_state(upstream, vec![anthropic_runtime_row()]);
        state
            .set_region_fresh("us-east-1", TokioInstant::now())
            .await;
        run_messages_request(
            state,
            messages_request(&body.to_string(), ANTHROPIC_REVISION),
        )
        .await
    }

    async fn mount_response(server: &MockServer, status: u16, content_type: &str, body: &str) {
        Mock::given(method("POST"))
            .and(path(BEDROCK_RUNTIME_UPSTREAM_PATH))
            .respond_with(ResponseTemplate::new(status).set_body_raw(body.to_owned(), content_type))
            .mount(server)
            .await;
    }

    async fn mount_chat_ok(server: &MockServer) {
        mount_response(
            server,
            200,
            "application/json",
            &json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}})
                .to_string(),
        )
        .await;
    }

    async fn read_http_request_body(stream: &mut TcpStream) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 4096];
        let header_end = loop {
            let count = stream.read(&mut buffer).await.expect("read request bytes");
            assert_ne!(count, 0, "upstream request ended before its headers");
            bytes.extend_from_slice(&buffer[..count]);
            if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                break end + 4;
            }
        };
        let headers = String::from_utf8_lossy(&bytes[..header_end]);
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().expect("valid content length"))
            })
            .expect("content length header");
        while bytes.len() < header_end + content_length {
            let count = stream.read(&mut buffer).await.expect("read request body");
            assert_ne!(count, 0, "upstream request body was truncated");
            bytes.extend_from_slice(&buffer[..count]);
        }
        bytes[header_end..header_end + content_length].to_vec()
    }

    async fn write_chunk(stream: &mut TcpStream, chunk: &[u8]) {
        let prefix = format!("{:X}\r\n", chunk.len());
        stream
            .write_all(prefix.as_bytes())
            .await
            .expect("write chunk prefix");
        stream.write_all(chunk).await.expect("write chunk body");
        stream
            .write_all(b"\r\n")
            .await
            .expect("write chunk terminator");
        stream.flush().await.expect("flush chunk");
    }

    #[test]
    fn bindings_v2_serves_runtime_chat_and_ignores_valid_mantle_rows() {
        let mut alternate_selector =
            runtime_row_with("selector-model", "vendor-profile.model:version", 40);
        alternate_selector["response_model"] = json!("selector-echo");
        let mantle = mantle_row(
            "mantle-model",
            "anthropic.mantle-model-v1",
            "mantle-echo",
            40,
        );
        let runtime_anthropic = runtime_anthropic_format_row();
        let parsed = snapshot(vec![
            runtime_row(),
            alternate_selector,
            runtime_anthropic,
            mantle,
        ]);
        assert_eq!(parsed.revision, 41);
        assert_eq!(parsed.bindings.len(), 4);
        assert!(parsed.bindings.contains_key(MODEL));
        assert!(parsed.bindings.contains_key("selector-model"));
        assert!(parsed.bindings.contains_key("runtime-anthropic-format"));
    }

    #[tokio::test]
    async fn amazon_chat_does_not_dispatch_another_providers_runtime_binding() {
        let upstream = MockServer::start().await;
        let mut other = runtime_row();
        other["provider"] = json!("openai");
        let state = test_state(&upstream, vec![other]);
        assert_eq!(state.selectors_for_region(REGION).await, [SELECTOR]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let response = run_request(
            state,
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_no_upstream(&upstream).await;
    }

    #[tokio::test]
    async fn runtime_anthropic_binding_contributes_verification_but_not_chat_routing() {
        let upstream = MockServer::start().await;
        let runtime_anthropic = runtime_anthropic_format_row();
        let state = test_state(&upstream, vec![runtime_anthropic]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;

        let response = run_request(
            state,
            request(
                &json!({"model":"runtime-anthropic-format"}).to_string(),
                "40",
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_no_upstream(&upstream).await;
    }

    #[tokio::test]
    async fn anthropic_runtime_messages_uses_sigv4_and_rewrites_the_model() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(BEDROCK_RUNTIME_MESSAGES_UPSTREAM_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "type":"message",
                "model":ANTHROPIC_RESPONSE_MODEL,
                "content":[],
                "usage":{"input_tokens":3,"output_tokens":2}
            })))
            .expect(1)
            .mount(&upstream)
            .await;
        let response = send_haiku(&upstream, Some(false)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), MAX_RESPONSE_BODY)
            .await
            .expect("Messages response body");
        let value: Value = serde_json::from_slice(&body).expect("Messages response JSON");
        assert_eq!(value["model"], ANTHROPIC_MODEL);
        assert_eq!(value["usage"]["input_tokens"], 3);

        let requests = upstream
            .received_requests()
            .await
            .expect("recorded request");
        let sent = &requests[0];
        let authorization = sent
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .expect("SigV4 authorization header");
        assert!(authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIDTEST/"));
        assert!(authorization.contains("/us-east-1/bedrock/aws4_request"));
        assert_eq!(
            sent.headers
                .get("anthropic-version")
                .and_then(|value| value.to_str().ok()),
            Some(crate::bedrock_mantle::ANTHROPIC_VERSION)
        );
        assert_eq!(
            sent.headers
                .get("anthropic-beta")
                .and_then(|value| value.to_str().ok()),
            Some("prompt-caching-2024-07-31")
        );
        let sent_body: Value = serde_json::from_slice(&sent.body).expect("signed body");
        assert_eq!(sent_body["model"], ANTHROPIC_SELECTOR);
    }

    #[tokio::test]
    async fn messages_waits_for_every_region_before_dispatch() {
        let upstream = MockServer::start().await;
        let mut row = anthropic_runtime_row();
        row["verify_regions"] = json!(["us-east-1", "us-west-2"]);
        let state = messages_test_state(&upstream, vec![row]);
        state
            .set_region_fresh("us-east-1", TokioInstant::now())
            .await;
        let body = json!({"model":ANTHROPIC_MODEL,"max_tokens":3,"messages":[{"role":"user","content":"hello"}]});
        let response = run_messages_request(
            state,
            messages_request(&body.to_string(), ANTHROPIC_REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_no_upstream(&upstream).await;
    }

    #[tokio::test]
    async fn anthropic_runtime_stream_requires_usage_before_message_stop() {
        let upstream = MockServer::start().await;
        let message_start = json!({
            "type":"message_start",
            "message":{
                "id":"m1",
                "type":"message",
                "role":"assistant",
                "model":ANTHROPIC_RESPONSE_MODEL,
                "content":[],
                "usage":{"input_tokens":3,"output_tokens":0}
            }
        });
        let message_delta = json!({
            "type":"message_delta",
            "delta":{"stop_reason":"end_turn"},
            "usage":{"output_tokens":2}
        });
        let stream = format!(
            "event: message_start\ndata: {message_start}\n\nevent: message_delta\ndata: {message_delta}\n\nevent: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
        );
        Mock::given(method("POST"))
            .and(path(BEDROCK_RUNTIME_MESSAGES_UPSTREAM_PATH))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_raw(stream, "text/event-stream"),
            )
            .mount(&upstream)
            .await;
        let response = send_haiku(&upstream, Some(true)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), MAX_RESPONSE_BODY)
            .await
            .expect("usage-complete stream");
        let body = String::from_utf8(body.to_vec()).expect("SSE bytes");
        assert!(body.contains(&format!("\"model\":\"{ANTHROPIC_MODEL}\"")));
        assert!(body.contains("\"output_tokens\":2"));
    }

    #[tokio::test]
    async fn interrupted_messages_stream_identifies_the_runtime_adapter() {
        let upstream = MockServer::start().await;
        let start = json!({
            "type": "message_start",
            "message": {"model": ANTHROPIC_RESPONSE_MODEL, "usage": {"input_tokens": 3}}
        });
        Mock::given(method("POST"))
            .and(path(BEDROCK_RUNTIME_MESSAGES_UPSTREAM_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                format!("event: message_start\ndata: {start}\n\n"),
                "text/event-stream",
            ))
            .mount(&upstream)
            .await;
        let response = send_haiku(&upstream, Some(true)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let ((_, failed), log) = capture_log(read_stream(response.into_body())).await;
        assert!(failed);
        assert!(
            log.contains("missing_terminal") && log.contains("adapter=Runtime"),
            "{log}"
        );
    }

    #[tokio::test]
    async fn messages_error_with_model_and_usage_is_never_relayed() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(BEDROCK_RUNTIME_MESSAGES_UPSTREAM_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "type":"error",
                "model":ANTHROPIC_RESPONSE_MODEL,
                "usage":{"input_tokens":3,"output_tokens":1},
                "error":{"message":"private diagnostic"}
            })))
            .mount(&upstream)
            .await;
        let (response, log) = capture_log(send_haiku(&upstream, None)).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(
            log.contains("upstream_response_invalid") && log.contains("adapter=Runtime"),
            "{log}"
        );
        assert!(!log.contains("private diagnostic"));
        let bytes = to_bytes(response.into_body(), 1024)
            .await
            .expect("public error");
        assert!(!String::from_utf8_lossy(&bytes).contains("private diagnostic"));
    }

    #[tokio::test]
    async fn anthropic_runtime_unary_rejects_missing_usage() {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(BEDROCK_RUNTIME_MESSAGES_UPSTREAM_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "type":"message",
                "model":ANTHROPIC_RESPONSE_MODEL,
                "content":[]
            })))
            .mount(&upstream)
            .await;
        let response = send_haiku(&upstream, None).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn anthropic_mantle_row_dispatches_to_the_existing_mantle_adapter() {
        let runtime_upstream = MockServer::start().await;
        let mantle = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "type":"message",
                "model":"claude-haiku-5-5",
                "content":[],
                "usage":{"input_tokens":2,"output_tokens":1}
            })))
            .expect(1)
            .mount(&mantle)
            .await;
        let mut state = messages_test_state(&runtime_upstream, vec![anthropic_mantle_row()])
            .with_test_mantle_url(format!("{}/v1/messages", mantle.uri()).as_str());
        state.client = production_http_client_with_user_agent(BEDROCK_RUNTIME_USER_AGENT)
            .expect("production transport");
        let response = run_messages_request(
            state,
            messages_request(
                &json!({
                    "model":ANTHROPIC_MODEL,
                    "max_tokens":3,
                    "messages":[{"role":"user","content":"hello"}]
                })
                .to_string(),
                ANTHROPIC_REVISION,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let requests = mantle.received_requests().await.expect("Mantle request");
        let sent = &requests[0];
        assert_eq!(sent.url.path(), "/v1/messages");
        assert_eq!(
            sent.headers
                .get("anthropic-beta")
                .and_then(|value| value.to_str().ok()),
            Some("prompt-caching-2024-07-31")
        );
        let sent_body: Value = serde_json::from_slice(&sent.body).expect("Mantle request body");
        assert_eq!(sent_body["model"], ANTHROPIC_MODEL);
        assert!(runtime_upstream
            .received_requests()
            .await
            .expect("Runtime calls")
            .is_empty());
    }

    #[test]
    fn bindings_v2_rejects_bad_selectors_regions_and_row_shapes() {
        let mut invalid = Vec::new();
        let mut value = payload(vec![runtime_row()]);
        value["bindings"][0]["upstream_model"] =
            json!("arn:aws:bedrock:us-east-2:123456789012:inference-profile/example");
        invalid.push(value);
        let mut value = payload(vec![runtime_row()]);
        value["bindings"][0]["upstream_model"] = json!("global.amazon/example");
        invalid.push(value);
        let mut value = payload(vec![runtime_row()]);
        value["bindings"][0]["region"] = json!("us.east-2");
        value["bindings"][0]["verify_regions"] = json!(["us.east-2"]);
        invalid.push(value);
        let mut value = payload(vec![runtime_row()]);
        value["bindings"][0]["verify_regions"] = json!(["us-west-2"]);
        invalid.push(value);
        let mut duplicate = runtime_row();
        duplicate["revision"] = json!(40);
        invalid.push(payload(vec![runtime_row(), duplicate]));
        let mut value = payload(vec![runtime_row()]);
        value["bindings"][0]["unknown"] = json!(true);
        invalid.push(value);
        let mut value = payload(vec![runtime_row()]);
        value["bindings"][0]["revision"] = json!(42);
        invalid.push(value);
        for value in invalid {
            assert!(parse_bindings_payload(value.to_string().as_bytes(), "mainnet").is_err());
        }
    }

    #[test]
    fn bindings_v2_rejects_invalid_ids_formats_regions_and_versions() {
        let mut invalid = Vec::new();
        for (key, value) in [
            ("provider", json!("bad/provider")),
            ("provider", json!(format!("p{}", "x".repeat(20)))),
            ("model", json!("bad/model")),
            (
                "model",
                json!(format!(
                    "m{}",
                    "x".repeat(gm_bedrock_verify::MAX_MODEL_ID_BYTES)
                )),
            ),
            ("endpoint", json!("unknown")),
            ("api_format", json!("unknown")),
            ("response_model", json!("bad/model")),
            ("region", json!(format!("us-{}-1", "x".repeat(32)))),
            ("revision", json!(0)),
        ] {
            let mut payload = payload(vec![runtime_row()]);
            payload["bindings"][0][key] = value;
            invalid.push(payload);
        }
        for regions in [
            json!([]),
            json!(["us-east-2", "us-east-2"]),
            json!([
                "us-east-2",
                "us-west-2",
                "eu-west-1",
                "ap-south-1",
                "ca-central-1",
                "sa-east-1",
                "me-central-1",
                "af-south-1",
                "eu-central-1"
            ]),
        ] {
            let mut payload = payload(vec![runtime_row()]);
            payload["bindings"][0]["verify_regions"] = regions;
            invalid.push(payload);
        }
        let mut wrong_schema = payload(vec![runtime_row()]);
        wrong_schema["schema_version"] = json!(1);
        invalid.push(wrong_schema);
        let mut wrong_network = payload(vec![runtime_row()]);
        wrong_network["network"] = json!("testnet");
        invalid.push(wrong_network);
        let mut unknown_envelope = payload(vec![runtime_row()]);
        unknown_envelope["extra"] = json!(true);
        invalid.push(unknown_envelope);
        let mut missing_envelope_field = payload(vec![runtime_row()]);
        missing_envelope_field
            .as_object_mut()
            .expect("payload object")
            .remove("revision");
        invalid.push(missing_envelope_field);
        let mut unsafe_snapshot_revision = payload(vec![runtime_row()]);
        unsafe_snapshot_revision["revision"] = json!(9_007_199_254_740_992_u64);
        invalid.push(unsafe_snapshot_revision);
        for payload in invalid {
            assert!(parse_bindings_payload(payload.to_string().as_bytes(), "mainnet").is_err());
        }
        let too_many = (0..=gm_bedrock_verify::MAX_MODEL_BINDINGS)
            .map(|index| runtime_row_with(&format!("model-{index}"), SELECTOR, 41))
            .collect::<Vec<_>>();
        assert!(
            parse_bindings_payload(payload(too_many).to_string().as_bytes(), "mainnet").is_err()
        );
    }

    #[test]
    fn bindings_v2_rejects_malformed_mantle_contracts_and_duplicate_json() {
        let mantle = mantle_row(
            "mantle-model",
            "anthropic.mantle-model-v1",
            "mantle-echo",
            40,
        );
        for (key, value) in [
            ("provider", json!("amazon")),
            ("api_format", json!("openai_chat")),
            ("region", json!("us-east-2")),
            ("upstream_model", json!("global.amazon.mantle-model")),
            ("verify_regions", json!(["us-east-1", "us-east-2"])),
        ] {
            let mut changed = mantle.clone();
            changed[key] = value;
            assert!(parse_bindings_payload(
                payload(vec![changed]).to_string().as_bytes(),
                "mainnet"
            )
            .is_err());
        }
        let mut mantle_with_retention_modes = mantle.clone();
        mantle_with_retention_modes["retention_modes"] = json!(["none"]);
        assert!(parse_bindings_payload(
            payload(vec![mantle_with_retention_modes])
                .to_string()
                .as_bytes(),
            "mainnet"
        )
        .is_err());
        let duplicated = br#"{"schema_version":2,"schema_version":2,"network":"mainnet","revision":41,"bindings":[]}"#;
        assert!(parse_bindings_payload(duplicated, "mainnet").is_err());
    }

    #[test]
    fn binding_name_does_not_override_registry_retention_modes() {
        for modes in [json!(["default"]), json!(["default", "none"])] {
            let mut binding = runtime_row();
            binding["model"] = json!("sample-model");
            binding["upstream_model"] = json!("global.amazon.sample-model");
            binding["retention_modes"] = modes;
            assert!(snapshot(vec![binding])
                .bindings
                .contains_key("sample-model"));
        }
    }

    #[test]
    fn bindings_v2_validates_runtime_retention_modes() {
        for modes in [json!(["default"]), json!(["default", "none"])] {
            let mut row = runtime_row();
            row["retention_modes"] = modes.clone();
            let parsed = snapshot(vec![row]);
            assert_eq!(
                parsed
                    .bindings
                    .get(MODEL)
                    .expect("runtime binding")
                    .retention_modes,
                serde_json::from_value::<Vec<String>>(modes).expect("valid modes")
            );
        }

        let mut missing = runtime_row();
        missing
            .as_object_mut()
            .expect("runtime row object")
            .remove("retention_modes");
        let mut invalid = vec![payload(vec![missing])];
        for modes in [
            json!([]),
            json!(["default", "none", "none"]),
            json!(["none", "default"]),
            json!(["none", "none"]),
            json!(["inherit"]),
            json!([1]),
        ] {
            let mut row = runtime_row();
            row["retention_modes"] = modes;
            invalid.push(payload(vec![row]));
        }
        for payload in invalid {
            assert!(parse_bindings_payload(payload.to_string().as_bytes(), "mainnet").is_err());
        }
    }

    #[tokio::test]
    async fn rejected_payload_preserves_the_cached_snapshot_timestamp() {
        let upstream = MockServer::start().await;
        let registry = MockServer::start().await;
        let state =
            test_state(&upstream, vec![runtime_row()]).with_test_registry_url(&registry.uri());
        let original = snapshot(vec![runtime_row()]);
        let fetched_at = cached_fetched_at(&state).await;
        let mut changed = runtime_row();
        changed["retention_modes"] = json!(["default"]);
        let oversized = json!({"bindings":"x".repeat(crate::bedrock_bindings::MAX_BINDINGS_BODY)});
        for rejected in [payload(vec![changed]), payload(vec![json!({})]), oversized] {
            let _mock = Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_json(rejected))
                .mount_as_scoped(&registry)
                .await;
            assert!(state.refresh_bindings().await.is_err());
            let shared = state.shared.read().await;
            let cached = shared.bindings.current.as_ref().expect("last good");
            assert_eq!(cached.fetched_at, fetched_at);
            assert_eq!(cached.snapshot, original);
            assert!(!shared
                .verification_gate
                .region_is_fresh(REGION, TokioInstant::now()));
        }
    }

    #[tokio::test]
    async fn empty_intersection_rejection_does_not_refresh_an_expired_snapshot() {
        let upstream = MockServer::start().await;
        let registry = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        let default_only = retention_row("default-only", SELECTOR, &["default"], 42);
        let none_only = retention_row("none-only", "us.amazon.none-only", &["none"], 42);
        let invalid_payload = payload(vec![default_only, none_only]);
        Mock::given(method("GET"))
            .and(path(BEDROCK_BINDINGS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(invalid_payload.clone()))
            .expect(1)
            .mount(&registry)
            .await;
        let state = test_state(&upstream, vec![runtime_row()])
            .with_test_registry_url(&format!("{}{BEDROCK_BINDINGS_PATH}", registry.uri()));
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let invalid = parse_bindings_payload(&invalid_payload.to_string().into_bytes(), "mainnet")
            .expect("well-formed registry bindings");

        let expired_at = expire_cached_snapshot(&state).await;
        let rejected_at = Instant::now();
        let result = state
            .shared
            .write()
            .await
            .apply_snapshot(invalid, rejected_at);
        assert_eq!(result, Err(EMPTY_RETENTION_INTERSECTION_ERROR));
        assert_eq!(cached_fetched_at(&state).await, expired_at);
        let response = run_request(
            state.clone(),
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(cached_fetched_at(&state).await, expired_at);

        let mut recovered = payload(vec![runtime_row()]);
        recovered["revision"] = json!(42);
        recovered["bindings"][0]["revision"] = json!(42);
        state
            .shared
            .write()
            .await
            .apply_snapshot(
                parse_bindings_payload(&recovered.to_string().into_bytes(), "mainnet")
                    .expect("valid replacement snapshot"),
                Instant::now(),
            )
            .expect("valid registry snapshot applies");
        assert!(state.shared.read().await.bindings.current.is_some());
    }

    #[tokio::test]
    async fn repeated_rejected_payloads_do_not_extend_runtime_admission() {
        let upstream = MockServer::start().await;
        let registry = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        Mock::given(method("GET"))
            .and(path(BEDROCK_BINDINGS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(payload(vec![json!({})])))
            .mount(&registry)
            .await;
        let state = test_state(&upstream, vec![runtime_row()])
            .with_test_registry_url(&format!("{}{BEDROCK_BINDINGS_PATH}", registry.uri()));
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let expired_at = expire_cached_snapshot(&state).await;

        for _ in 0..3 {
            assert!(state.refresh_bindings().await.is_err());
        }
        assert_eq!(cached_fetched_at(&state).await, expired_at);
        let response = run_request(
            state,
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_no_upstream(&upstream).await;
    }

    #[tokio::test]
    async fn empty_intersection_without_a_snapshot_leaves_requests_unavailable() {
        let upstream = MockServer::start().await;
        let registry = MockServer::start().await;
        let default_only = retention_row("default-only", SELECTOR, &["default"], 42);
        let none_only = retention_row("none-only", "us.amazon.none-only", &["none"], 42);
        let invalid_payload = payload(vec![default_only, none_only]);
        Mock::given(method("GET"))
            .and(path(BEDROCK_BINDINGS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(invalid_payload.clone()))
            .mount(&registry)
            .await;
        let state = test_state(&upstream, vec![])
            .with_test_registry_url(&format!("{}{BEDROCK_BINDINGS_PATH}", registry.uri()));
        {
            let mut shared = state.shared.write().await;
            shared.bindings = BindingCache::default();
        }
        let invalid = parse_bindings_payload(&invalid_payload.to_string().into_bytes(), "mainnet")
            .expect("well-formed registry bindings");
        assert_eq!(
            state
                .shared
                .write()
                .await
                .apply_snapshot(invalid, Instant::now()),
            Err(EMPTY_RETENTION_INTERSECTION_ERROR)
        );

        let response = run_request(
            state.clone(),
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(state.shared.read().await.bindings.current.is_none());
    }

    #[test]
    fn bindings_v2_accepts_a_zero_revision_empty_snapshot() {
        let value = json!({
            "schema_version": 2,
            "network": "mainnet",
            "revision": 0,
            "bindings": [],
        });
        let parsed = parse_bindings_payload(value.to_string().as_bytes(), "mainnet")
            .expect("zero is allowed for the snapshot revision");
        assert_eq!(parsed.revision, 0);
        assert!(parsed.bindings.is_empty());
    }

    #[test]
    fn inbound_execution_headers_are_single_and_canonical() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            EXECUTION_POLICY_HEADER,
            HeaderValue::from_static(EXACT_CANONICAL_NO_REPLAY_POLICY),
        );
        headers.insert(
            MODEL_BINDING_REVISION_HEADER,
            HeaderValue::from_static("41"),
        );
        assert_eq!(validate_execution_headers(&headers), Some(41));
        let mut extra = headers.clone();
        extra.insert("x-ignored", HeaderValue::from_static("ignored"));
        assert_eq!(validate_execution_headers(&extra), Some(41));

        let invalid_cases: [(&str, HeaderMutation); 10] = [
            ("missing policy", |headers| {
                headers.remove(EXECUTION_POLICY_HEADER);
            }),
            ("wrong policy", |headers| {
                headers.insert(
                    EXECUTION_POLICY_HEADER,
                    HeaderValue::from_static("best-effort"),
                );
            }),
            ("duplicate policy", |headers| {
                headers.append(
                    EXECUTION_POLICY_HEADER,
                    HeaderValue::from_static(EXACT_CANONICAL_NO_REPLAY_POLICY),
                );
            }),
            ("missing content type", |headers| {
                headers.remove(CONTENT_TYPE);
            }),
            ("parameterized content type", |headers| {
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                );
            }),
            ("duplicate content type", |headers| {
                headers.append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            }),
            ("missing revision", |headers| {
                headers.remove(MODEL_BINDING_REVISION_HEADER);
            }),
            ("duplicate revision", |headers| {
                headers.append(
                    MODEL_BINDING_REVISION_HEADER,
                    HeaderValue::from_static("41"),
                );
            }),
            ("noncanonical revision", |headers| {
                headers.insert(
                    MODEL_BINDING_REVISION_HEADER,
                    HeaderValue::from_static("041"),
                );
            }),
            ("zero revision", |headers| {
                headers.insert(MODEL_BINDING_REVISION_HEADER, HeaderValue::from_static("0"));
            }),
        ];
        for (case, mutate) in invalid_cases {
            let mut headers = headers.clone();
            mutate(&mut headers);
            assert_eq!(validate_execution_headers(&headers), None, "{case}");
        }
    }

    #[test]
    fn request_body_denies_store_and_metadata_but_keeps_store_false() {
        for body in [
            json!({"model":MODEL,"store":true}),
            json!({"model":MODEL,"store":"x"}),
            json!({"model":MODEL,"metadata":{}}),
            json!({"model":MODEL,"stream":"true"}),
        ] {
            assert_eq!(
                prepare_request_body(body.to_string().as_bytes()).err(),
                Some(Reject::InvalidBody)
            );
        }
        let prepared =
            prepare_request_body(json!({"model":MODEL,"store":false}).to_string().as_bytes())
                .expect("store false is allowed");
        assert_eq!(prepared.fields["store"], false);
        assert_eq!(prepared.model, MODEL);
        assert_eq!(
            prepare_request_body(br#"{"model":"sample-model","model":"other"}"#).err(),
            Some(Reject::InvalidBody)
        );
    }

    #[test]
    fn chat_request_body_accepts_large_tool_schema_integers() {
        let body = br#"{"model":"sample-model","messages":[{"role":"user","content":"hello"}],"tools":[{"name":"check_value","input_schema":{"type":"object","properties":{"value":{"type":"number","exclusiveMaximum":18446744073709551616}}}}]}"#;
        let prepared = prepare_request_body(body).expect("chat body");
        let default_value: Value = serde_json::from_slice(body).expect("serde_json body");
        assert_eq!(Value::Object(prepared.fields), default_value);
    }

    #[test]
    fn request_body_accepts_only_supported_service_tiers() {
        let without_tier = prepare_request_body(json!({"model":MODEL}).to_string().as_bytes())
            .expect("an omitted service tier is allowed");
        assert!(!without_tier.fields.contains_key("service_tier"));

        for service_tier in [Value::Null, json!("auto"), json!("default")] {
            let body = json!({"model":MODEL,"service_tier":service_tier});
            let prepared = prepare_request_body(body.to_string().as_bytes())
                .expect("supported service tier is allowed");
            assert_eq!(prepared.fields["service_tier"], body["service_tier"]);
        }

        for service_tier in [
            json!("priority"),
            json!("flex"),
            json!("reserved_capacity"),
            json!("unsupported"),
            json!(0),
            json!(false),
            json!({}),
            json!([]),
        ] {
            let body = json!({"model":MODEL,"service_tier":service_tier});
            assert_eq!(
                prepare_request_body(body.to_string().as_bytes()).err(),
                Some(Reject::InvalidBody),
                "refused service tier: {}",
                body["service_tier"]
            );
        }

        let (status, error_type, message) = Reject::InvalidBody.public_error();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error_type, "invalid_request_error");
        assert_eq!(message, "Bedrock Chat Completions body is invalid");
    }

    #[tokio::test]
    async fn request_size_method_and_path_limits_are_enforced_before_dispatch() {
        let upstream = MockServer::start().await;
        let state = test_state(&upstream, vec![runtime_row()]);
        let mut oversized = request("", REVISION);
        *oversized.body_mut() = Body::from(vec![b'x'; MAX_REQUEST_BODY + 1]);
        let response = run_request(state.clone(), oversized).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let mut wrong_method = request(&json!({"model":MODEL}).to_string(), REVISION);
        *wrong_method.method_mut() = Method::GET;
        assert_eq!(
            forward_request(state.clone(), wrong_method).await.err(),
            Some(Reject::Method)
        );
        let wrong_path = Request::builder()
            .method(Method::POST)
            .uri("/v1/chat/completions?beta=true")
            .body(Body::empty())
            .expect("valid query request");
        assert_eq!(
            forward_request(state, wrong_path).await.err(),
            Some(Reject::Path)
        );
        assert_no_upstream(&upstream).await;
    }

    #[test]
    fn runtime_url_uses_only_the_binding_region() {
        let url =
            runtime_url("eu-west-1", BEDROCK_RUNTIME_UPSTREAM_PATH).expect("valid runtime region");
        assert_eq!(
            url.as_str(),
            "https://bedrock-runtime.eu-west-1.amazonaws.com/openai/v1/chat/completions"
        );
        assert!(runtime_url("us.east-1", BEDROCK_RUNTIME_UPSTREAM_PATH).is_err());
    }

    #[test]
    fn verification_gate_starts_closed_and_requires_both_tiers() {
        let mut gate = VerificationGate::default();
        let settings = BedrockVerificationSettings::default();
        let now = TokioInstant::now();
        assert!(!gate.region_is_fresh(REGION, now));
        gate.mark_fast_verified(REGION, now);
        assert!(!gate.region_is_fresh(REGION, now));
        gate.mark_full_verified(REGION, now, &[]);
        assert!(gate.region_is_fresh(REGION, now));
        assert!(!gate.region_is_fresh(REGION, now + settings.fast_freshness()));
        gate.mark_fast_verified(REGION, now);
        assert!(!gate.region_is_fresh(REGION, now + settings.full_freshness()));
    }

    #[test]
    fn full_observation_does_not_admit_a_region_without_fast_verification() {
        let mut gate = VerificationGate::default();
        let now = TokioInstant::now();
        gate.mark_full_verified(REGION, now, &[]);
        assert!(!gate.region_is_fresh(REGION, now));
        gate.mark_fast_verified(REGION, now);
        assert!(gate.region_is_fresh(REGION, now));
    }

    #[tokio::test]
    async fn binding_refresher_fetches_the_v2_registry_route() {
        let registry = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(BEDROCK_BINDINGS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(payload(vec![runtime_row()])))
            .mount(&registry)
            .await;
        let upstream = MockServer::start().await;
        let state = test_state(&upstream, vec![runtime_row()])
            .with_test_registry_url(&format!("{}{BEDROCK_BINDINGS_PATH}", registry.uri()));
        state
            .refresh_bindings()
            .await
            .expect("the fixed v2 registry document refreshes");
        let received = registry
            .received_requests()
            .await
            .expect("registry requests");
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].url.path(), BEDROCK_BINDINGS_PATH);
    }

    #[tokio::test]
    async fn closed_verification_gate_returns_503_before_any_upstream_request() {
        let upstream = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        let state = test_state(&upstream, vec![runtime_row()]);
        let response = run_request(
            state,
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(MODEL_BINDING_REVISION_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(REVISION)
        );
        let body = to_bytes(response.into_body(), 1024)
            .await
            .expect("fixed gate error body");
        let value: Value = serde_json::from_slice(&body).expect("OpenAI error body");
        assert_eq!(
            value["error"]["message"],
            "Bedrock account verification is not current"
        );
        assert_no_upstream(&upstream).await;
    }

    /// A transient check error closes the region until both tiers pass a
    /// check started after it; a check already running does not reopen it.
    #[tokio::test]
    async fn a_suspended_region_reopens_only_after_both_tiers_pass_again() {
        let upstream = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        let state = test_state(&upstream, vec![runtime_row()]);
        let now = TokioInstant::now();
        let back = |seconds| {
            now.checked_sub(Duration::from_secs(seconds))
                .expect("instant")
        };
        state.set_region_fresh(REGION, back(10)).await;
        let status = |state| chat_status(state, MODEL, REVISION);
        assert_eq!(status(state.clone()).await, StatusCode::OK);

        state.region_suspension(REGION).await.record(back(5));
        assert_eq!(status(state.clone()).await, StatusCode::SERVICE_UNAVAILABLE);

        let selectors = state.selectors_for_region(REGION).await;
        state
            .mark_full_verified(REGION, back(4), &selectors, &Notify::new())
            .await;
        assert_eq!(
            status(state.clone()).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "a full sweep alone does not stand in for the fast tier's own pass"
        );
        state.mark_fast_verified(REGION, back(3)).await;
        assert_eq!(status(state.clone()).await, StatusCode::OK);

        state.region_suspension(REGION).await.record(back(2));
        state.mark_fast_verified(REGION, back(1)).await;
        state
            .mark_full_verified(REGION, back(3), &selectors, &Notify::new())
            .await;
        assert_eq!(
            status(state.clone()).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "a full sweep started before the error does not reopen the region"
        );
        state
            .mark_full_verified(REGION, back(1), &selectors, &Notify::new())
            .await;
        assert_eq!(status(state.clone()).await, StatusCode::OK);
        assert_eq!(
            upstream
                .received_requests()
                .await
                .expect("upstream request count")
                .len(),
            3,
            "only the open requests reached the upstream"
        );
    }

    #[tokio::test]
    async fn the_transient_hook_closes_the_region_and_wakes_the_full_sweep() {
        let upstream = MockServer::start().await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let refresh = Arc::new(tokio::sync::Notify::new());
        let hook =
            crate::bedrock_runtime_verify::suspend_on_transient(&state, REGION, Some(&refresh))
                .await;
        hook();
        assert!(!state
            .shared
            .read()
            .await
            .verification_gate
            .region_is_fresh(REGION, TokioInstant::now()));
        tokio::time::timeout(Duration::from_millis(100), refresh.notified())
            .await
            .expect("the full sweep is woken");
    }

    #[tokio::test]
    async fn the_full_tier_hook_closes_the_region_without_waking_itself() {
        let upstream = MockServer::start().await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let hook = crate::bedrock_runtime_verify::suspend_on_transient(&state, REGION, None).await;
        hook();
        assert!(!state
            .shared
            .read()
            .await
            .verification_gate
            .region_is_fresh(REGION, TokioInstant::now()));
    }

    #[tokio::test]
    async fn an_incomplete_report_mid_sweep_closes_the_region() {
        let upstream = MockServer::start().await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let refresh = Arc::new(tokio::sync::Notify::new());
        let report =
            crate::bedrock_runtime_verify::suspend_on_transient(&state, REGION, Some(&refresh))
                .await;
        report();
        assert!(
            !state
                .shared
                .read()
                .await
                .verification_gate
                .region_is_fresh(REGION, TokioInstant::now()),
            "the gate must close before the verifier callback returns"
        );
        tokio::time::timeout(Duration::from_millis(500), refresh.notified())
            .await
            .expect("the full sweep is woken");
        assert!(!state
            .shared
            .read()
            .await
            .verification_gate
            .region_is_fresh(REGION, TokioInstant::now()));
    }

    #[tokio::test]
    async fn a_recovered_lookup_still_needs_a_new_full_sweep() {
        let upstream = MockServer::start().await;
        let state = test_state(&upstream, vec![runtime_row()]);
        let started_at = TokioInstant::now();
        state.set_region_fresh(REGION, started_at).await;
        let refresh = Arc::new(tokio::sync::Notify::new());
        let report =
            crate::bedrock_runtime_verify::suspend_on_transient(&state, REGION, None).await;
        report();
        let selectors = state.selectors_for_region(REGION).await;
        state
            .mark_full_verified(REGION, started_at, &selectors, &refresh)
            .await;
        tokio::time::timeout(Duration::from_millis(100), refresh.notified())
            .await
            .expect("a recovered lookup must reschedule the suspended sweep");
    }

    #[tokio::test]
    async fn transient_suspension_does_not_hide_a_later_finding_in_the_same_sweep() {
        let upstream = MockServer::start().await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let started_at = TokioInstant::now();
        state
            .region_suspension(REGION)
            .await
            .record(TokioInstant::now());
        let mut reported = None;
        state
            .report_fatal_if_region_is_served_since(REGION, started_at, |admitted| {
                reported = Some(admitted);
            })
            .await;
        assert_eq!(reported, Some(true));
    }

    #[tokio::test]
    async fn admission_retry_keeps_the_running_tiers_suspension_handle() {
        let upstream = MockServer::start().await;
        let state = test_state(&upstream, vec![runtime_row()]);
        let handle = state.region_suspension(REGION).await;
        state
            .report_fatal_if_region_is_served(REGION, |admitted| assert!(!admitted))
            .await;
        let observed_at = TokioInstant::now();
        handle.record(observed_at);
        assert_eq!(
            state.region_suspension(REGION).await.latest(),
            Some(observed_at)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn admission_retry_requires_evidence_collected_after_the_failure() {
        let upstream = MockServer::start().await;
        let state = test_state(&upstream, vec![runtime_row()]);
        let selectors = state.selectors_for_region(REGION).await;
        let old_sweep = TokioInstant::now();
        tokio::time::advance(Duration::from_secs(1)).await;
        state
            .report_fatal_if_region_is_served(REGION, |admitted| assert!(!admitted))
            .await;
        tokio::time::advance(Duration::from_secs(1)).await;
        state.mark_fast_verified(REGION, TokioInstant::now()).await;
        let refresh = Notify::new();
        state
            .mark_full_verified(REGION, old_sweep, &selectors, &refresh)
            .await;
        assert_eq!(
            chat_status(state.clone(), MODEL, REVISION).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_no_upstream(&upstream).await;
        tokio::time::timeout(Duration::from_secs(1), refresh.notified())
            .await
            .expect("retry full sweep");
        state
            .mark_full_verified(REGION, TokioInstant::now(), &selectors, &refresh)
            .await;
        assert!(state
            .shared
            .read()
            .await
            .verification_gate
            .region_is_fresh(REGION, TokioInstant::now()));
    }

    #[tokio::test]
    async fn a_fatal_report_says_whether_the_region_was_ever_admitted() {
        let upstream = MockServer::start().await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.mark_fast_verified(REGION, TokioInstant::now()).await;
        let mut reported = None;
        state
            .report_fatal_if_region_is_served(REGION, |admitted| reported = Some(admitted))
            .await;
        assert_eq!(reported, Some(false), "fast tier alone is not admission");

        let state = test_state(&upstream, vec![runtime_row()]);
        // Both tiers passed, but never fresh together: the first full sweep
        // started a minute ago, past the 45-second fast freshness, and the
        // fast tier has not passed since then.
        let a_minute_ago = TokioInstant::now()
            .checked_sub(Duration::from_secs(60))
            .expect("an instant a minute back");
        state.mark_fast_verified(REGION, a_minute_ago).await;
        state
            .mark_full_verified(REGION, a_minute_ago, &[], &Notify::new())
            .await;
        {
            let shared = state.shared.read().await;
            let times = &shared.verification_gate.regions[REGION];
            assert!(times.fast_verified_at.is_some() && times.full_verified_at.is_some());
        }
        state
            .report_fatal_if_region_is_served(REGION, |admitted| reported = Some(admitted))
            .await;
        assert_eq!(
            reported,
            Some(false),
            "never fresh together is not admission"
        );

        state.set_region_fresh(REGION, TokioInstant::now()).await;
        state
            .report_fatal_if_region_is_served(REGION, |admitted| reported = Some(admitted))
            .await;
        assert_eq!(reported, Some(true));

        state
            .report_fatal_if_region_is_served(REGION, |admitted| reported = Some(admitted))
            .await;
        assert_eq!(reported, Some(false), "a cleared region starts over");
    }

    #[tokio::test]
    async fn fast_definitive_fatal_closes_an_admitted_region_before_the_receiver_acts() {
        let upstream = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        assert!(state
            .shared
            .read()
            .await
            .verification_gate
            .region_is_fresh(REGION, TokioInstant::now()));
        let (fatal_tx, mut fatal_rx) = tokio::sync::mpsc::unbounded_channel();

        state
            .report_fatal_if_region_is_served(REGION, |admitted| {
                assert!(admitted);
                let _ = fatal_tx
                    .send(crate::bedrock_runtime_verify::FatalVerificationReason::FastDefinitive);
            })
            .await;

        let response = run_request(
            state.clone(),
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_no_upstream(&upstream).await;
        assert_eq!(
            fatal_rx.try_recv(),
            Ok(crate::bedrock_runtime_verify::FatalVerificationReason::FastDefinitive)
        );
        assert!(!state
            .shared
            .read()
            .await
            .verification_gate
            .region_is_fresh(REGION, TokioInstant::now()));
    }

    #[tokio::test(start_paused = true)]
    async fn gate_returns_503_at_fast_freshness_deadline_without_upstream_request() {
        let upstream = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        let state = test_state(&upstream, vec![runtime_row()]);
        let settings = BedrockVerificationSettings::default();
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        tokio::time::advance(settings.fast_freshness()).await;
        let response = run_request(
            state,
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_no_upstream(&upstream).await;
    }

    #[tokio::test]
    async fn gate_cleared_during_request_preparation_returns_503_without_upstream_request() {
        let upstream = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        let mut state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        state.test_clear_verification_after_request_preparation = true;

        let response = run_request(
            state,
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_no_upstream(&upstream).await;
    }

    #[tokio::test]
    async fn applied_snapshot_closes_new_region_and_keeps_existing_region_serving() {
        let upstream = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        let state = test_state(&upstream, vec![runtime_row()]);
        let now = TokioInstant::now();
        state.set_region_fresh(REGION, now).await;
        let mut updates = state.subscribe_to_binding_snapshots().await;
        apply_rows(
            &state,
            vec![
                runtime_row_with(MODEL, SELECTOR, 42),
                runtime_row_for(
                    "new-model",
                    "us.amazon.new-model",
                    RESPONSE_MODEL,
                    "us-west-2",
                    42,
                ),
            ],
        )
        .await
        .expect("apply updated binding snapshot");
        assert!(updates.changed().await.is_ok());

        let inputs = state.reconcile_verification_regions().await;
        let main_region = inputs.get(REGION).expect("main region inputs");
        assert_eq!(main_region.selectors, vec![SELECTOR.to_owned()]);
        assert_eq!(main_region.retention_modes, vec!["none"]);
        let other_region = inputs.get("us-west-2").expect("new region inputs");
        assert_eq!(
            other_region.selectors,
            vec!["us.amazon.new-model".to_owned()]
        );
        assert!(state
            .shared
            .read()
            .await
            .verification_gate
            .region_is_fresh(REGION, TokioInstant::now()));
        assert!(!state
            .shared
            .read()
            .await
            .verification_gate
            .region_is_fresh("us-west-2", TokioInstant::now()));

        let blocked = run_request(
            state.clone(),
            request(&json!({"model":"new-model"}).to_string(), "42"),
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
        let served = run_request(state, request(&json!({"model":MODEL}).to_string(), "42")).await;
        assert_eq!(served.status(), StatusCode::OK);
        let requests = upstream
            .received_requests()
            .await
            .expect("upstream request count");
        assert_eq!(requests.len(), 1);
    }

    #[tokio::test]
    async fn reordered_profile_regions_preserve_runtime_admission() {
        let upstream = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        let mut original = runtime_row();
        original["verify_regions"] = json!([REGION, "us-west-2"]);
        let state = test_state(&upstream, vec![original]);
        for region in [REGION, "us-west-2"] {
            state.set_region_fresh(region, TokioInstant::now()).await;
        }

        let mut updated = runtime_row_with(MODEL, SELECTOR, 42);
        updated["verify_regions"] = json!(["us-west-2", REGION]);
        apply_rows(&state, vec![updated]).await.expect("refresh");
        let response = run_request(state, request(&json!({"model":MODEL}).to_string(), "42")).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn changed_serving_rows_reset_admission_even_with_the_same_intersection() {
        let upstream = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        let mut wider = runtime_row_with("other-model", SELECTOR, 41);
        wider["verify_regions"] = json!([REGION, "us-west-2"]);
        let state = test_state(&upstream, vec![runtime_row(), wider]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        assert_eq!(
            chat_status(state.clone(), MODEL, REVISION).await,
            StatusCode::OK
        );

        // Removing the wider row leaves the same selector and intersection.
        apply_rows(&state, vec![runtime_row_with(MODEL, SELECTOR, 42)])
            .await
            .expect("remove wider binding");
        assert_eq!(
            chat_status(state, MODEL, "42").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn a_reintroduced_region_cannot_reuse_the_removed_policy() {
        let upstream = MockServer::start().await;
        let mut original = runtime_row();
        original["retention_modes"] = json!(["default"]);
        let state = test_state(&upstream, vec![original]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let mut removed = snapshot(vec![]);
        removed.revision = 42;
        let mut next = snapshot(vec![runtime_row()]);
        next.revision = 43;
        next.bindings.get_mut(MODEL).expect("binding").revision = 43;
        // The snapshot watch can coalesce both updates before reconciliation.
        let mut shared = state.shared.write().await;
        shared
            .apply_snapshot(removed, Instant::now())
            .expect("remove");
        shared.apply_snapshot(next, Instant::now()).expect("re-add");
        assert!(!shared
            .verification_gate
            .region_is_fresh(REGION, TokioInstant::now()));
    }

    #[tokio::test]
    async fn tighter_regional_modes_require_both_checks_to_start_again() {
        let upstream = MockServer::start().await;
        let mut original = runtime_row();
        original["retention_modes"] = json!(["default", "none"]);
        let state = test_state(&upstream, vec![original.clone()]);
        let before = TokioInstant::now();
        state.set_region_fresh(REGION, before).await;

        // A second binding narrows the region even for the unchanged first row.
        let mut second = runtime_row();
        second["model"] = json!("other-model");
        let mut updated = snapshot(vec![original, second]);
        updated.revision += 1;
        state
            .shared
            .write()
            .await
            .apply_snapshot(updated, Instant::now())
            .expect("refresh");
        let status = |state| async move {
            run_request(
                state,
                request(&json!({"model":MODEL}).to_string(), REVISION),
            )
            .await
            .status()
        };
        assert_eq!(status(state.clone()).await, StatusCode::SERVICE_UNAVAILABLE);
        let selectors = state.selectors_for_region(REGION).await;
        state
            .mark_full_verified(REGION, before, &selectors, &Notify::new())
            .await;
        state.mark_fast_verified(REGION, TokioInstant::now()).await;
        assert_eq!(status(state.clone()).await, StatusCode::SERVICE_UNAVAILABLE);
        assert_no_upstream(&upstream).await;

        mount_chat_ok(&upstream).await;
        state
            .mark_full_verified(REGION, TokioInstant::now(), &selectors, &Notify::new())
            .await;
        state
            .report_fatal_if_region_is_served_since(REGION, before, |_| {
                unreachable!("old sweep cannot revoke new admission")
            })
            .await;
        assert_eq!(status(state).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn new_selector_in_an_admitted_region_waits_for_full_evidence() {
        const NEW_MODEL: &str = "new-sample-model";
        const NEW_SELECTOR: &str = "us.amazon.sample-2.0";

        let upstream = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;

        apply_rows(
            &state,
            vec![runtime_row(), runtime_row_with(NEW_MODEL, NEW_SELECTOR, 42)],
        )
        .await
        .expect("apply updated binding snapshot");

        let blocked = run_request(
            state.clone(),
            request(&json!({"model":NEW_MODEL}).to_string(), "42"),
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_no_upstream(&upstream).await;

        let existing = run_request(
            state.clone(),
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(existing.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!state
            .shared
            .read()
            .await
            .verification_gate
            .region_is_fresh(REGION, TokioInstant::now()));

        let verified_selectors = vec![SELECTOR.to_owned(), NEW_SELECTOR.to_owned()];
        state.mark_fast_verified(REGION, TokioInstant::now()).await;
        state
            .mark_full_verified(
                REGION,
                TokioInstant::now(),
                &verified_selectors,
                &Notify::new(),
            )
            .await;
        let served = run_request(
            state.clone(),
            request(&json!({"model":NEW_MODEL}).to_string(), "42"),
        )
        .await;
        assert_eq!(served.status(), StatusCode::OK);
        let existing = run_request(
            state.clone(),
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(existing.status(), StatusCode::OK);
        assert_eq!(
            upstream
                .received_requests()
                .await
                .expect("upstream requests after full selector evidence")
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn fresh_binding_is_served_while_another_regions_gate_is_stale() {
        let upstream = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        let second = runtime_row_for(
            "stale-model",
            "us.amazon.stale-model",
            RESPONSE_MODEL,
            "us-west-2",
            41,
        );
        let state = test_state(&upstream, vec![runtime_row(), second]);
        let now = TokioInstant::now();
        state.set_region_fresh(REGION, now).await;
        {
            let mut shared = state.shared.write().await;
            shared.verification_gate.mark_fast_verified(
                "us-west-2",
                now - BedrockVerificationSettings::default().fast_freshness(),
            );
            shared
                .verification_gate
                .mark_full_verified("us-west-2", now, &[]);
        }
        let served = run_request(
            state.clone(),
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(served.status(), StatusCode::OK);
        let blocked = run_request(
            state,
            request(&json!({"model":"stale-model"}).to_string(), REVISION),
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            upstream
                .received_requests()
                .await
                .expect("upstream requests")
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn runtime_preserves_large_tool_schema_bounds_on_the_wire() {
        let upstream = MockServer::start().await;
        mount_chat_ok(&upstream).await;
        Mock::given(method("POST"))
            .and(path(BEDROCK_RUNTIME_MESSAGES_UPSTREAM_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "model":ANTHROPIC_RESPONSE_MODEL,
                "usage":{"input_tokens":1,"output_tokens":1}
            })))
            .mount(&upstream)
            .await;
        let schema = r#"{"type":"object","properties":{"id":{"type":"integer","exclusiveMaximum":18446744073709551617}}}"#;
        let chat = test_state(&upstream, vec![runtime_row()]);
        chat.set_region_fresh(REGION, TokioInstant::now()).await;
        let body = format!(
            r#"{{"model":"{MODEL}","messages":[{{"role":"user","content":"hello"}}],"tools":[{{"type":"function","function":{{"name":"lookup","parameters":{schema}}}}}]}}"#
        );
        assert_eq!(
            run_request(chat, request(&body, REVISION)).await.status(),
            StatusCode::OK
        );

        let messages = messages_test_state(&upstream, vec![anthropic_runtime_row()]);
        messages
            .set_region_fresh("us-east-1", TokioInstant::now())
            .await;
        let body = format!(
            r#"{{"model":"{ANTHROPIC_MODEL}","max_tokens":32,"messages":[{{"role":"user","content":"hello"}}],"tools":[{{"name":"lookup","input_schema":{schema}}}]}}"#
        );
        assert_eq!(
            run_messages_request(messages, messages_request(&body, ANTHROPIC_REVISION))
                .await
                .status(),
            StatusCode::OK
        );

        let requests = upstream.received_requests().await.expect("recorded bodies");
        assert_eq!(requests.len(), 2);
        for req in requests {
            let wire = std::str::from_utf8(&req.body).expect("JSON body");
            assert!(wire.contains("18446744073709551617"), "{wire}");
        }
    }

    #[tokio::test]
    async fn rewrites_only_model_and_sends_the_signed_runtime_header_set() {
        let upstream = MockServer::start().await;
        mount_response(
            &upstream,
            200,
            "application/json",
            &json!({"id":"chatcmpl-1","model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}}).to_string(),
        )
        .await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let inbound = json!({
            "model": MODEL,
            "messages": [{"role":"user","content":"hello"}],
            "store": false,
            "temperature": 0.4,
        });
        let mut req = request(&inbound.to_string(), REVISION);
        req.headers_mut()
            .insert("x-ignored", HeaderValue::from_static("discard"));
        req.headers_mut()
            .insert("anthropic-beta", HeaderValue::from_static("ignored"));
        req.headers_mut()
            .insert("openai-project", HeaderValue::from_static("ignored"));
        let response = run_request(state, req).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(MODEL_BINDING_REVISION_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(REVISION)
        );
        let body = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("canonical Chat Completions response");
        let response_value: Value = serde_json::from_slice(&body).expect("JSON response");
        assert_eq!(response_value["model"], MODEL);
        let received = upstream
            .received_requests()
            .await
            .expect("upstream requests");
        assert_eq!(received.len(), 1);
        let sent: Value = serde_json::from_slice(&received[0].body).expect("upstream JSON");
        let mut expected = inbound;
        expected["model"] = json!(SELECTOR);
        assert_eq!(sent, expected);
        let allowed = [
            "accept",
            "authorization",
            "content-length",
            "content-type",
            "host",
            "user-agent",
            "x-amz-content-sha256",
            "x-amz-date",
        ];
        for name in received[0].headers.keys() {
            assert!(
                allowed.contains(&name.as_str()),
                "unexpected upstream header {name}"
            );
        }
        assert_eq!(
            received[0]
                .headers
                .get("user-agent")
                .and_then(|value| value.to_str().ok()),
            Some(BEDROCK_RUNTIME_USER_AGENT)
        );
        let authorization = received[0]
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .expect("SigV4 authorization");
        assert!(authorization.contains("/us-east-2/bedrock/aws4_request"));
        assert!(
            authorization
                .contains("SignedHeaders=accept;content-type;host;x-amz-content-sha256;x-amz-date"),
            "{authorization}"
        );
        assert!(received[0].headers.contains_key("x-amz-content-sha256"));
        assert!(!received[0].headers.contains_key("openai-project"));
        assert!(!received[0].headers.contains_key("anthropic-beta"));
        assert!(!received[0].headers.contains_key("x-ignored"));
    }

    #[tokio::test]
    async fn malformed_or_incomplete_unary_responses_are_502_and_not_echoed() {
        for (status, provider_body) in [
            (200, json!({"model":"other-private-model"}).to_string()),
            (200, json!({"model":RESPONSE_MODEL,"error":{"message":"provider-secret-text"}}).to_string()),
            (200, json!({"model":RESPONSE_MODEL}).to_string()),
            (200, json!({"model":RESPONSE_MODEL,"usage":null}).to_string()),
            (200, json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":3}}).to_string()),
            (500, "provider-secret-text".to_owned()),
        ] {
            let upstream = MockServer::start().await;
            mount_response(&upstream, status, "application/json", &provider_body).await;
            let state = test_state(&upstream, vec![runtime_row()]);
            state.set_region_fresh(REGION, TokioInstant::now()).await;
            let response = run_request(
                state,
                request(&json!({"model":MODEL}).to_string(), REVISION),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            let body = to_bytes(response.into_body(), 1024)
                .await
                .expect("fixed gateway error");
            let body: Value = serde_json::from_slice(&body).expect("fixed JSON error");
            assert_eq!(body["error"]["type"], "api_error");
            assert_eq!(body["error"]["message"], "Bedrock Runtime request failed");
            assert!(!body.to_string().contains("other-private-model"));
            assert!(!body.to_string().contains("provider-secret-text"));
        }
    }

    fn stream_frame(model: &str) -> String {
        format!("data: {{\"id\":\"chatcmpl-1\",\"model\":\"{model}\"}}\n\n")
    }

    fn padded_chat_frame() -> Vec<u8> {
        let prefix = format!(r#"data: {{"model":"{RESPONSE_MODEL}","padding":""#);
        let mut frame = prefix.into_bytes();
        frame.resize(MAX_STREAM_FRAME - 2, b'x');
        frame.extend_from_slice(b"\"}");
        frame
    }

    async fn read_stream(body: Body) -> (Vec<u8>, bool) {
        let mut source = body.into_data_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = source.next().await {
            match chunk {
                Ok(chunk) => bytes.extend_from_slice(&chunk),
                Err(_) => return (bytes, true),
            }
        }
        (bytes, false)
    }

    #[tokio::test]
    async fn first_stream_identity_mismatch_returns_no_upstream_bytes() {
        let upstream = MockServer::start().await;
        mount_response(
            &upstream,
            200,
            "text/event-stream",
            &format!("{}data: [DONE]\n\n", stream_frame("wrong-model")),
        )
        .await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let response = run_request(
            state,
            request(&json!({"model":MODEL,"stream":true}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = to_bytes(response.into_body(), 1024)
            .await
            .expect("fixed identity error");
        assert!(!String::from_utf8_lossy(&body).contains("data:"));
    }

    #[tokio::test]
    async fn first_json_object_frame_must_carry_the_response_model() {
        let stream = format!(
            "data: {{\"id\":\"chatcmpl-1\"}}\n\n{}",
            stream_frame(RESPONSE_MODEL)
        );
        let source: BoxBodyStream = stream::iter([Ok(Bytes::from(stream))]).boxed();
        assert_eq!(
            prime_chat_stream(source, RESPONSE_MODEL, MODEL, &mut StreamUsage::default())
                .await
                .err(),
            Some(Reject::Upstream)
        );
    }

    #[tokio::test]
    async fn stream_frames_and_unverified_preamble_have_separate_limits() {
        let oversized_preamble = format!(
            ": {}\n\n{}",
            "x".repeat(MAX_STREAM_PREAMBLE),
            stream_frame(RESPONSE_MODEL)
        );
        let source: BoxBodyStream = stream::iter([Ok(Bytes::from(oversized_preamble))]).boxed();
        assert_eq!(
            prime_chat_stream(source, RESPONSE_MODEL, MODEL, &mut StreamUsage::default())
                .await
                .err(),
            Some(Reject::Upstream)
        );

        let oversized_frame = format!(
            "data: {{\"model\":\"{RESPONSE_MODEL}\",\"padding\":\"{}\"}}\n\n",
            "x".repeat(MAX_STREAM_FRAME)
        );
        let source: BoxBodyStream = stream::iter([Ok(Bytes::from(oversized_frame))]).boxed();
        assert_eq!(
            prime_chat_stream(source, RESPONSE_MODEL, MODEL, &mut StreamUsage::default())
                .await
                .err(),
            Some(Reject::Upstream)
        );
    }

    #[tokio::test]
    async fn chat_frame_limit_excludes_preceding_blank_lines() {
        let mut frame = padded_chat_frame();
        frame.extend_from_slice(b"\n\n");
        let source = stream::iter([
            Ok(Bytes::from_static(b"\r")),
            Ok(Bytes::from_static(b"\n")),
            Ok(Bytes::from(frame.clone())),
            Ok(Bytes::from_static(b"\n")),
            Ok(Bytes::from(frame)),
            Ok(Bytes::from_static(b"data: {\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n")),
        ]).boxed();
        let mut usage = StreamUsage::default();
        let (first, pending, source) = prime_chat_stream(source, RESPONSE_MODEL, MODEL, &mut usage)
            .await
            .expect("first frame at the limit");
        assert!(first.starts_with(b"\r\ndata: "));
        let rest = transform_chat_stream(
            source,
            pending,
            RESPONSE_MODEL.to_owned(),
            MODEL.to_owned(),
            usage,
        );
        let (bytes, failed) = read_stream(Body::from_stream(rest)).await;
        assert!(!failed);
        assert!(bytes.starts_with(&first[1..]));
        assert!(bytes.ends_with(b"data: [DONE]\n\n"));
    }

    #[tokio::test]
    async fn chat_frame_limit_excludes_complete_and_split_separators() {
        let frame = padded_chat_frame();
        for separator in ["\n\n", "\r\n\r\n"] {
            let mut usage = StreamUsage::default();
            let mut chunk = frame.clone();
            chunk.extend_from_slice(separator.as_bytes());
            let chunk = Bytes::from(chunk);
            let source = stream::iter([
                Ok(chunk.clone()),
                Ok(chunk.slice(..chunk.len() - 1)),
                Ok(chunk.slice(chunk.len() - 1..)),
                Ok(Bytes::from_static(b"data: {\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n")),
            ]).boxed();
            let (first, pending, source) =
                prime_chat_stream(source, RESPONSE_MODEL, MODEL, &mut usage)
                    .await
                    .expect("complete first frame at the limit");
            assert!(first.ends_with(separator.as_bytes()));
            let mut rest = transform_chat_stream(
                source,
                pending,
                RESPONSE_MODEL.to_owned(),
                MODEL.to_owned(),
                usage,
            );
            let second = rest
                .next()
                .await
                .expect("second frame")
                .expect("split separator");
            assert!(first == second);
            assert!(rest.next().await.expect("usage").is_ok());
            assert_eq!(
                rest.next().await.expect("end").expect("done"),
                "data: [DONE]\n\n"
            );
            assert!(rest.next().await.is_none());
        }
    }

    async fn assert_incomplete_stream(last: &str, include_usage: bool) {
        let upstream = MockServer::start().await;
        let stream = format!("{}{last}data: [DONE]\n\n", stream_frame(RESPONSE_MODEL));
        mount_response(&upstream, 200, "text/event-stream", &stream).await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let body = json!({"model": MODEL, "stream": true, "stream_options": {"include_usage": include_usage}});
        let response = run_request(state, request(&body.to_string(), REVISION)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let (bytes, failed) = read_stream(response.into_body()).await;
        assert!(failed, "stream succeeded with {last:?}");
        assert!(!String::from_utf8_lossy(&bytes).contains("[DONE]"));
    }

    #[tokio::test]
    async fn runtime_stream_error_cannot_be_followed_by_success() {
        assert_incomplete_stream("data: {\"error\":{\"message\":\"stopped\"}}\n\n", false).await;
    }

    #[tokio::test]
    async fn runtime_stream_rejects_an_explicit_error_event_without_an_error_wrapper() {
        assert_incomplete_stream(
            "event: error\r\ndata: {\"message\":\"stopped\"}\r\n\r\n",
            false,
        )
        .await;
        assert_incomplete_stream(
            "data: {\"type\":\"error\",\"message\":\"stopped\"}\n\n",
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn runtime_done_allows_empty_lines_but_no_later_event() {
        for split in [0, 1, 2, 3] {
            let tail = b"\r\n\n";
            let mut pending = BytesMut::from(&b"data: [DONE]\n\n"[..]);
            pending.extend_from_slice(&tail[..split]);
            let source = stream::iter([Ok(Bytes::from_static(&tail[split..]))]).boxed();
            let mut rest = transform_chat_stream(
                source,
                pending,
                RESPONSE_MODEL.to_owned(),
                MODEL.to_owned(),
                StreamUsage {
                    current: true,
                    ..StreamUsage::default()
                },
            );
            assert_eq!(
                rest.next().await.expect("done").expect("empty lines"),
                "data: [DONE]\n\n"
            );
            assert!(rest.next().await.is_none());
        }
        assert_incomplete_stream("data: [DONE]\n\n\n", false).await;
    }

    #[tokio::test]
    async fn chat_stream_preserves_numeric_fields_when_rewriting_frames() {
        let choices = r#""choices":[{"logprobs":{"content":[{"token":"word","logprob":-0.1234567890123456789}]}}]"#;
        let body = format!(
            "data: {{\"model\":\"{RESPONSE_MODEL}\",{choices}}}\n\ndata: {{\"error\":null,{choices}}}\n\ndata: {{\"usage\":{{\"prompt_tokens\":1,\"completion_tokens\":2}}}}\n\ndata: [DONE]\n\n"
        );
        let mut frames = transform_chat_stream(
            stream::empty().boxed(),
            BytesMut::from(body.as_bytes()),
            RESPONSE_MODEL.to_owned(),
            MODEL.to_owned(),
            StreamUsage::default(),
        );
        for has_model in [true, false] {
            let frame = frames.next().await.expect("frame").expect("valid delta");
            let wire = std::str::from_utf8(&frame).expect("UTF-8");
            assert_eq!(wire.contains(&format!(r#""model":"{MODEL}""#)), has_model);
            assert!(!wire.contains("\"error\""));
            assert!(wire.contains("-0.1234567890123456789"), "{wire}");
        }
        assert!(frames.next().await.expect("usage").is_ok());
        assert_eq!(
            frames.next().await.expect("end").expect("done"),
            "data: [DONE]\n\n"
        );
    }

    #[tokio::test]
    async fn chat_usage_preserves_escaped_keys_and_normalizes_null_error() {
        for (data, expected_key) in [
            (
                r#"{"us\u0061ge":{"prompt_tokens":2,"completion_tokens":1}}"#,
                r#""us\u0061ge""#,
            ),
            (
                r#"{"error":null,"usage":{"prompt_tokens":2,"completion_tokens":1}}"#,
                r#""usage""#,
            ),
        ] {
            let tail = format!("data: {data}\n\ndata: [DONE]\n\n");
            let mut frames = transform_chat_stream(
                stream::empty().boxed(),
                BytesMut::from(tail.as_bytes()),
                RESPONSE_MODEL.to_owned(),
                MODEL.to_owned(),
                StreamUsage::default(),
            );
            let frame = frames.next().await.expect("usage").expect("valid JSON");
            let text = std::str::from_utf8(&frame).expect("UTF-8");
            assert!(text.contains(expected_key));
            assert!(!text.contains("\"error\""));
            assert_eq!(
                frames.next().await.expect("end").expect("done"),
                "data: [DONE]\n\n"
            );
        }
    }

    #[tokio::test]
    async fn final_usage_must_be_readable_by_the_gateway() {
        for prefix in ["unknown: extra\n", ": ping\r\rdata: [DONE]\r\r: more\n"] {
            let frame = format!(
                "{prefix}data: {{\"usage\":{{\"prompt_tokens\":1,\"completion_tokens\":2}}}}\n\n"
            );
            assert_incomplete_stream(&frame, true).await;
        }
    }

    #[tokio::test]
    async fn runtime_stream_requires_requested_usage() {
        assert_incomplete_stream("", true).await;
    }

    #[tokio::test]
    async fn runtime_stream_needs_usage_for_the_last_content() {
        assert_incomplete_stream(
            concat!(
                "data: {\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":1}}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"more\"}}],\"usage\":null}\n\n",
            ),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn runtime_stream_accepts_mixed_lf_and_crlf_event_boundaries() {
        let upstream = MockServer::start().await;
        let stream = format!(
            "data: {{\"model\":\"{RESPONSE_MODEL}\"}}\n\r\ndata: {{\"usage\":{{\"prompt_tokens\":2,\"completion_tokens\":1,\"total_tokens\":3}}}}\r\n\r\ndata: [DONE]\r\n\n"
        );
        mount_response(&upstream, 200, "text/event-stream", &stream).await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let response = run_request(
            state,
            request(&json!({"model":MODEL,"stream":true}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let (bytes, failed) = read_stream(response.into_body()).await;
        assert!(!failed);
        assert_eq!(bytes, stream.replace(RESPONSE_MODEL, MODEL).as_bytes());
    }

    #[tokio::test]
    async fn runtime_stream_keeps_cumulative_counts_across_deltas() {
        for (prompt, completion, valid) in
            [(3, 1, false), (1, 4, false), (3, 2, true), (3, 4, true)]
        {
            let first =
                json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":3,"completion_tokens":2}});
            let last = json!({"choices":[],"usage":{"prompt_tokens":prompt,"completion_tokens":completion}});
            let body = format!(
                "data: {first}\n\ndata: {{\"usage\":null}}\n\ndata: {last}\n\ndata: [DONE]\n\n"
            );
            let upstream = MockServer::start().await;
            mount_response(&upstream, 200, "text/event-stream", &body).await;
            let state = test_state(&upstream, vec![runtime_row()]);
            state.set_region_fresh(REGION, TokioInstant::now()).await;
            let response = run_request(
                state,
                request(&json!({"model":MODEL,"stream":true}).to_string(), REVISION),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let (bytes, failed) = read_stream(response.into_body()).await;
            assert_eq!(failed, !valid, "{last}");
            assert_eq!(String::from_utf8_lossy(&bytes).contains("[DONE]"), valid);
        }
    }

    #[tokio::test]
    async fn runtime_stream_rejects_invalid_token_counts() {
        for usage in [
            json!({}),
            json!({"prompt_tokens":1,"completion_tokens":-1}),
            json!({"prompt_tokens":1,"completion_tokens":2,"total_tokens":4}),
        ] {
            assert_incomplete_stream(
                &format!("data: {{\"choices\":[],\"usage\":{usage}}}\n\n"),
                true,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn malformed_usage_cannot_complete_a_chat_stream() {
        let stream = format!(
            "{}data: {{\"usage\":\n\ndata: [DONE]\n\n",
            stream_frame(RESPONSE_MODEL)
        );
        let source: BoxBodyStream = stream::iter([Ok(Bytes::from(stream))]).boxed();
        let (_, pending, source) =
            prime_chat_stream(source, RESPONSE_MODEL, MODEL, &mut StreamUsage::default())
                .await
                .expect("valid prefix");
        let mut rest = transform_chat_stream(
            source,
            pending,
            RESPONSE_MODEL.to_owned(),
            MODEL.to_owned(),
            StreamUsage::default(),
        );
        assert!(matches!(rest.next().await, Some(Err(_))));
        assert!(rest.next().await.is_none(), "no successful terminator");
    }

    #[tokio::test]
    async fn every_stream_model_is_rewritten_and_done_is_required() {
        let upstream = MockServer::start().await;
        let good = format!(
            "{}{}data: {{\"usage\":{{\"prompt_tokens\":2,\"completion_tokens\":1,\"total_tokens\":3}}}}\n\ndata: [DONE]\n\n",
            stream_frame(RESPONSE_MODEL),
            stream_frame(RESPONSE_MODEL)
        );
        mount_response(&upstream, 200, "text/event-stream", &good).await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let response = run_request(
            state,
            request(&json!({"model":MODEL,"stream":true}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let (bytes, failed) = read_stream(response.into_body()).await;
        assert!(!failed);
        let output = String::from_utf8(bytes).expect("SSE output");
        assert_eq!(output.matches(MODEL).count(), 2);
        assert!(!output.contains(RESPONSE_MODEL));
        assert!(output.contains("data: [DONE]"));

        let upstream = MockServer::start().await;
        mount_response(
            &upstream,
            200,
            "text/event-stream",
            &stream_frame(RESPONSE_MODEL),
        )
        .await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let response = run_request(
            state,
            request(&json!({"model":MODEL,"stream":true}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let (bytes, failed) = read_stream(response.into_body()).await;
        assert!(failed);
        assert!(String::from_utf8_lossy(&bytes).contains(MODEL));
    }

    #[tokio::test]
    async fn null_stream_options_still_request_usage() {
        let upstream = MockServer::start().await;
        let stream = format!(
            "{}data: {{\"usage\":{{\"prompt_tokens\":1,\"completion_tokens\":1}}}}\n\ndata: [DONE]\n\n",
            stream_frame(RESPONSE_MODEL)
        );
        mount_response(&upstream, 200, "text/event-stream", &stream).await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let input = json!({"model": MODEL, "stream": true, "stream_options": null});
        let response = run_request(state, request(&input.to_string(), REVISION)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let requests = upstream
            .received_requests()
            .await
            .expect("recorded requests");
        let body: Value = requests[0].body_json().expect("signed upstream body");
        assert_eq!(body["stream_options"], json!({"include_usage": true}));
    }

    #[tokio::test]
    async fn streaming_usage_request_is_forwarded_and_sse_is_relayed_incrementally() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local upstream");
        let address = listener.local_addr().expect("local upstream address");
        let first_frame = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"one\"}}}}],\"id\":\"chatcmpl-1\",\"model\":\"{MODEL}\"}}\n\n"
        );
        let usage_frame =
            "data: {\"choices\":[],\"id\":\"chatcmpl-1\",\"usage\":{\"completion_tokens\":1,\"prompt_tokens\":1,\"total_tokens\":2}}\n\n";
        let done_frame = "data: [DONE]\n\n";
        let upstream_first_frame = first_frame.clone();
        let (request_tx, request_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept request");
            let request_body = read_http_request_body(&mut stream).await;
            request_tx
                .send(request_body)
                .expect("send request body to test");
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                )
                .await
                .expect("write upstream response headers");
            write_chunk(&mut stream, upstream_first_frame.as_bytes()).await;
            release_rx
                .await
                .expect("test releases remaining SSE frames");
            write_chunk(&mut stream, usage_frame.as_bytes()).await;
            write_chunk(&mut stream, done_frame.as_bytes()).await;
            stream
                .write_all(b"0\r\n\r\n")
                .await
                .expect("finish chunked response");
        });

        let upstream = format!("http://{address}{BEDROCK_RUNTIME_UPSTREAM_PATH}");
        let mut binding = runtime_row();
        binding["response_model"] = json!(MODEL);
        let state = BedrockRuntimeState::for_test(&upstream, snapshot(vec![binding]));
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let input = json!({
            "model": MODEL,
            "messages": [{"role":"user","content":"hello"}],
            "stream": true,
            "stream_options": {"include_usage": false},
        });
        let response = tokio::time::timeout(
            Duration::from_secs(1),
            forward_request(state, request(&input.to_string(), REVISION)),
        )
        .await
        .expect("adapter should return after priming the first SSE frame")
        .expect("valid streaming response");
        assert_eq!(response.status(), StatusCode::OK);

        let forwarded: Value =
            serde_json::from_slice(&request_rx.await.expect("capture upstream request body"))
                .expect("parse forwarded request body");
        assert_eq!(forwarded["stream"], true);
        assert_eq!(forwarded["stream_options"]["include_usage"], true);
        assert_eq!(forwarded["model"], SELECTOR);

        let mut caller = response.into_body().into_data_stream();
        let first = tokio::time::timeout(Duration::from_secs(1), caller.next())
            .await
            .expect("first caller frame must not wait for the final usage chunk")
            .expect("first caller frame")
            .expect("valid first caller frame");
        assert_eq!(first.as_ref(), first_frame.as_bytes());

        release_tx.send(()).expect("release usage and done frames");
        let mut received = first.to_vec();
        while let Some(chunk) = caller.next().await {
            received.extend_from_slice(&chunk.expect("caller SSE chunk"));
        }
        let expected = format!("{first_frame}{usage_frame}{done_frame}");
        assert_eq!(received, expected.as_bytes());
        upstream_task.await.expect("upstream task completed");
    }

    #[tokio::test]
    async fn later_stream_identity_mismatch_aborts_after_the_valid_prefix() {
        let upstream = MockServer::start().await;
        let body = format!(
            "{}{}data: [DONE]\n\n",
            stream_frame(RESPONSE_MODEL),
            stream_frame("wrong-private-model")
        );
        mount_response(&upstream, 200, "text/event-stream", &body).await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let response = run_request(
            state,
            request(&json!({"model":MODEL,"stream":true}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let (bytes, failed) = read_stream(response.into_body()).await;
        assert!(failed);
        let output = String::from_utf8_lossy(&bytes);
        assert!(output.contains(MODEL));
        assert!(!output.contains("wrong-private-model"));
    }

    #[test]
    fn error_categories_keep_openai_shape_and_numeric_retry_after() {
        let unauthorized = Reject::UpstreamUnauthorized.public_error();
        let forbidden = Reject::UpstreamForbidden.public_error();
        assert_eq!(unauthorized.0, StatusCode::UNAUTHORIZED);
        assert!(unauthorized.2.contains("invalid_api_key"));
        assert_eq!(forbidden.0, StatusCode::FORBIDDEN);
        assert!(forbidden.2.contains("invalid_api_key"));
        assert_eq!(
            Reject::UpstreamTooLarge.public_error().0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let throttled = Reject::UpstreamThrottled {
            retry_after_secs: Some(17),
        }
        .into_response(Some(41));
        assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            throttled
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("17")
        );
        let body_type = Reject::VerificationNotCurrent.public_error().1;
        assert_eq!(body_type, "api_error");
    }
}
