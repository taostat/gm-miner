//! Fixed `OpenAI` Chat Completions adapter for registry-authorized Bedrock Runtime models.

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
    routing::{any, get},
    Router,
};
use bytes::BytesMut;
use futures_util::{stream, StreamExt};
use gm_bedrock_verify::{
    find_chat_sse_frame, sign_request_with_payload_checksum, valid_chat_usage, valid_model_id,
    valid_region, valid_runtime_retention_modes, valid_runtime_selector, BedrockCredentials,
    SigningRequest,
};
#[cfg(test)]
use reqwest::redirect::Policy;
use reqwest::{Client, Url};
use serde_json::{Map, Value};
use tokio::{
    net::TcpListener,
    sync::{watch, Notify, RwLock},
    time::Instant as TokioInstant,
};
use tracing::info;

use crate::bedrock_runtime_verify::BedrockVerificationSettings;
use crate::{
    bedrock_bindings::{
        object_has_only_keys, parse_bindings_envelope, registry_url_for_network,
        BindingCache as GenericBindingCache, BindingLookupFailure, BindingRefreshControl,
        BindingRow, BindingStore, BindingsSnapshot as GenericBindingsSnapshot,
    },
    bedrock_mantle::{
        production_http_client_with_user_agent, read_bounded_body, response as mantle_response,
        response_with_binding_revision, retry_after_secs, signals_prompt_too_long,
        valid_bedrock_selector, validate_execution_headers, BoundedBodyError, ERROR_BODY_WAIT,
        MAX_ERROR_BODY, MAX_REQUEST_BODY, MAX_RESPONSE_BODY, MAX_STREAM_FRAME, MAX_STREAM_PREAMBLE,
        MODEL_BINDING_REVISION_HEADER,
    },
    strict_json::parse_unique_json,
};

/// Loopback address used by the `OpenAI` Chat Completions adapter.
pub const BEDROCK_RUNTIME_BIND_ADDR: &str = "127.0.0.1:8086";

const BEDROCK_RUNTIME_BINDINGS_PATH: &str = "/model-bindings/bedrock/v2";
const BEDROCK_RUNTIME_PATH: &str = "/v1/chat/completions";
const BEDROCK_RUNTIME_USER_AGENT: &str = "gm-bedrock-runtime-adapter/1";
const BEDROCK_RUNTIME_UPSTREAM_PATH: &str = "/openai/v1/chat/completions";
const EMPTY_RETENTION_INTERSECTION_ERROR: &str =
    "Runtime binding verification region has no shared retention mode";
type BindingsSnapshot = GenericBindingsSnapshot<ModelBinding>;
type BindingCache = GenericBindingCache<ModelBinding, Reject>;
type BoxBodyStream = futures_util::stream::BoxStream<'static, Result<Bytes, io::Error>>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ModelBinding {
    provider: String,
    model: String,
    upstream_model: String,
    response_model: String,
    region: String,
    verify_regions: Vec<String>,
    retention_modes: Vec<String>,
    revision: u64,
    api_format: ApiFormat,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RegionVerificationInputs {
    pub(crate) selectors: Vec<String>,
    pub(crate) retention_modes: Vec<String>,
}

#[derive(Default)]
struct RegionVerificationAccumulator {
    selectors: BTreeSet<String>,
    retention_modes: BTreeSet<String>,
    has_binding: bool,
}

impl BindingRow for ModelBinding {
    fn revision(&self) -> u64 {
        self.revision
    }
}

struct RuntimeSharedState {
    bindings: BindingCache,
    verification_inputs: BTreeMap<String, RegionVerificationInputs>,
    binding_snapshot_error: Option<&'static str>,
    verification_gate: VerificationGate,
    snapshot_updates: watch::Sender<u64>,
}

impl Default for RuntimeSharedState {
    fn default() -> Self {
        let (snapshot_updates, _) = watch::channel(0);
        Self {
            bindings: BindingCache::default(),
            verification_inputs: BTreeMap::new(),
            binding_snapshot_error: None,
            verification_gate: VerificationGate::default(),
            snapshot_updates,
        }
    }
}

impl RuntimeSharedState {
    fn verification_inputs(
        snapshot: &BindingsSnapshot,
    ) -> BTreeMap<String, RegionVerificationInputs> {
        let mut inputs = BTreeMap::<String, RegionVerificationAccumulator>::new();
        for binding in snapshot.bindings.values() {
            for region in &binding.verify_regions {
                let input = inputs.entry(region.clone()).or_default();
                input.selectors.insert(binding.upstream_model.clone());
                if input.has_binding {
                    input
                        .retention_modes
                        .retain(|mode| binding.retention_modes.contains(mode));
                } else {
                    input
                        .retention_modes
                        .extend(binding.retention_modes.iter().cloned());
                    input.has_binding = true;
                }
            }
        }
        inputs
            .into_iter()
            .map(|(region, input)| {
                (
                    region,
                    RegionVerificationInputs {
                        selectors: input.selectors.into_iter().collect(),
                        retention_modes: input.retention_modes.into_iter().collect(),
                    },
                )
            })
            .collect()
    }
}

impl BindingStore<ModelBinding> for RuntimeSharedState {
    fn apply_snapshot(
        &mut self,
        snapshot: BindingsSnapshot,
        now: Instant,
    ) -> Result<(), &'static str> {
        let inputs = Self::verification_inputs(&snapshot);
        let empty_regions = inputs
            .iter()
            .filter(|(_, input)| input.retention_modes.is_empty())
            .map(|(region, _)| region.clone())
            .collect::<Vec<_>>();
        if !empty_regions.is_empty() {
            self.binding_snapshot_error = Some(EMPTY_RETENTION_INTERSECTION_ERROR);
            for region in empty_regions {
                tracing::error!(
                    region,
                    "Bedrock Runtime registry snapshot has no shared retention mode; snapshot rejected"
                );
            }
            return Err(EMPTY_RETENTION_INTERSECTION_ERROR);
        }
        let regions_to_suspend = inputs
            .iter()
            .filter(|&(region, next)| {
                self.verification_inputs.get(region).is_none_or(|previous| {
                    previous
                        .retention_modes
                        .iter()
                        .any(|mode| !next.retention_modes.contains(mode))
                })
            })
            .map(|(region, _)| region.clone())
            .collect::<Vec<_>>();
        self.bindings.apply(snapshot, now)?;
        // Close the gate under the snapshot write lock. A check already in
        // flight can still finish against the wider policy after publication.
        // A removal and re-addition can coalesce into one watch notification.
        let changed_at = TokioInstant::now();
        for region in regions_to_suspend {
            self.verification_gate.suspend(&region, changed_at);
        }
        self.verification_inputs = inputs;
        self.binding_snapshot_error = None;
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
    fast_admitted: bool,
    full_admitted: bool,
    /// Both tiers were fresh together at least once, so the region could serve.
    admitted: bool,
    /// A check hit a transient error at this instant; the region stays closed
    /// until both tiers pass a check started after it.
    suspension: RegionSuspension,
    /// Start of the latest passing fast check. Unlike `fast_verified_at`, a
    /// full sweep does not advance it, so reopening needs the fast tier's own
    /// pass.
    fast_checked_at: Option<TokioInstant>,
}

impl RegionVerificationTimes {
    fn serves(
        &self,
        now: TokioInstant,
        fast_freshness: Duration,
        full_freshness: Duration,
    ) -> bool {
        self.suspension.latest().is_none_or(|since| {
            self.fast_checked_at.is_some_and(|at| at > since)
                && self.full_verified_at.is_some_and(|at| at > since)
        }) && self.fast_admitted
            && self.full_admitted
            && is_fresh(self.fast_verified_at, now, fast_freshness)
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
    #[must_use]
    pub fn region_is_fresh(&self, region: &str, now: TokioInstant) -> bool {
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

    pub(crate) fn retain_regions<'a>(&mut self, regions: impl IntoIterator<Item = &'a String>) {
        let regions = regions.into_iter().cloned().collect::<BTreeSet<_>>();
        self.regions.retain(|region, _| regions.contains(region));
        for region in regions {
            self.regions.entry(region).or_default();
        }
    }

    pub(crate) fn mark_fast_verified(&mut self, region: &str, at: TokioInstant) {
        let times = self.regions.entry(region.to_owned()).or_default();
        if times.fast_verified_at.is_none_or(|previous| at > previous) {
            times.fast_verified_at = Some(at);
        }
        if times.fast_checked_at.is_none_or(|previous| at > previous) {
            times.fast_checked_at = Some(at);
        }
        times.fast_admitted = true;
        self.note_admission(region);
    }

    /// Close `region` until both tiers pass a check started after `at`.
    pub(crate) fn suspend(&mut self, region: &str, at: TokioInstant) {
        let times = self.regions.entry(region.to_owned()).or_default();
        times.suspension.record(at);
    }

    fn note_admission(&mut self, region: &str) {
        if self.region_is_fresh(region, TokioInstant::now()) {
            if let Some(times) = self.regions.get_mut(region) {
                times.admitted = true;
            }
        }
    }

    fn mark_fast_observed(&mut self, region: &str, at: TokioInstant) {
        let times = self.regions.entry(region.to_owned()).or_default();
        if times.fast_verified_at.is_none_or(|previous| at > previous) {
            times.fast_verified_at = Some(at);
        }
        self.note_admission(region);
    }

    pub(crate) fn mark_full_verified(
        &mut self,
        region: &str,
        at: TokioInstant,
        selectors: &[String],
    ) {
        let times = self.regions.entry(region.to_owned()).or_default();
        if times.full_verified_at.is_none_or(|previous| at > previous) {
            times.full_verified_at = Some(at);
            times.full_verified_selectors = selectors.iter().cloned().collect();
        }
        times.full_admitted = true;
        self.note_admission(region);
    }

    /// Remove the region's evidence and return whether it was ever servable.
    fn clear_region(&mut self, region: &str) -> bool {
        let Some(times) = self.regions.get_mut(region) else {
            return false;
        };
        // Both tier callbacks live across admission retries and still write
        // to this handle. Reset only the evidence they collected.
        let previous = std::mem::take(times);
        times.suspension = previous.suspension;
        previous.admitted
    }

    #[cfg(test)]
    fn set_fast_verified_at(&mut self, region: &str, at: TokioInstant) {
        self.mark_fast_verified(region, at);
    }

    #[cfg(test)]
    fn set_full_verified_at(&mut self, region: &str, at: TokioInstant) {
        self.mark_full_verified(region, at, &[]);
    }
}

fn is_fresh(verified_at: Option<TokioInstant>, now: TokioInstant, freshness: Duration) -> bool {
    verified_at.is_some_and(|verified_at| {
        now >= verified_at && now.duration_since(verified_at) < freshness
    })
}

struct InferenceCredentials {
    access_key_id: String,
    secret_access_key: String,
}

/// Shared state for the fixed Bedrock Runtime adapter.
#[derive(Clone)]
pub struct BedrockRuntimeState {
    client: Client,
    credentials: Arc<InferenceCredentials>,
    verification_credentials: Arc<BedrockCredentials>,
    shared: Arc<RwLock<RuntimeSharedState>>,
    refresh: BindingRefreshControl<ModelBinding, Reject, RuntimeSharedState>,
    #[cfg(test)]
    test_upstream_url: Option<String>,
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
        let refresh = BindingRefreshControl::new(
            client.clone(),
            network,
            &registry_origin,
            BEDROCK_RUNTIME_BINDINGS_PATH,
            shared.clone(),
            parse_bindings_payload,
        );
        Ok(Self {
            client,
            credentials: Arc::new(InferenceCredentials {
                access_key_id: access_key_id.clone(),
                secret_access_key: secret_access_key.clone(),
            }),
            verification_credentials: Arc::new(BedrockCredentials::new(
                access_key_id,
                secret_access_key,
            )),
            shared,
            refresh,
            #[cfg(test)]
            test_upstream_url: None,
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
        let verification_inputs = RuntimeSharedState::verification_inputs(&snapshot);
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
            "https://registry.saygm.com",
            BEDROCK_RUNTIME_BINDINGS_PATH,
            shared.clone(),
            parse_bindings_payload,
        );
        Self {
            client,
            credentials: Arc::new(InferenceCredentials {
                access_key_id: "AKIDTEST".to_owned(),
                secret_access_key: "test-secret".to_owned(),
            }),
            verification_credentials: Arc::new(BedrockCredentials::new("AKIDTEST", "test-secret")),
            shared,
            refresh,
            test_upstream_url: Some(upstream_url.to_owned()),
            test_clear_verification_after_request_preparation: false,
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

    #[cfg(test)]
    async fn set_region_fresh(&self, region: &str, now: TokioInstant) {
        let selectors = self.selectors_for_region(region).await;
        let mut shared = self.shared.write().await;
        shared.verification_gate.set_fast_verified_at(region, now);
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

    pub(crate) async fn verification_inputs(&self) -> BTreeMap<String, RegionVerificationInputs> {
        self.shared.read().await.verification_inputs.clone()
    }

    async fn binding_snapshot_is_healthy(&self) -> bool {
        self.shared.read().await.binding_snapshot_error.is_none()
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

    pub(crate) async fn reconcile_verification_regions(&self, regions: &[String]) {
        self.shared
            .write()
            .await
            .verification_gate
            .retain_regions(regions);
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

    pub(crate) async fn mark_fast_verified(&self, region: &str, at: TokioInstant) {
        self.shared
            .write()
            .await
            .verification_gate
            .mark_fast_verified(region, at);
    }

    pub(crate) async fn mark_full_verified(
        &self,
        region: &str,
        at: TokioInstant,
        selectors: &[String],
        refresh: &Notify,
    ) {
        let mut shared = self.shared.write().await;
        // A throttled lookup can succeed on retry. This sweep still started
        // before the suspension, so it cannot renew evidence or reopen service.
        if shared
            .verification_gate
            .regions
            .get(region)
            .and_then(|times| times.suspension.latest())
            .is_some_and(|since| at <= since)
        {
            refresh.notify_one();
            return;
        }
        shared.verification_gate.mark_fast_observed(region, at);
        shared
            .verification_gate
            .mark_full_verified(region, at, selectors);
    }

    /// Close `region` and, when the current bindings name it, call `report`
    /// with whether the region had been admitted to serve.
    pub(crate) async fn report_fatal_if_region_is_served(
        &self,
        region: &str,
        report: impl FnOnce(bool),
    ) {
        let mut shared = self.shared.write().await;
        let admitted = shared.verification_gate.clear_region(region);
        let is_served = shared.bindings.current.as_ref().is_some_and(|cached| {
            cached
                .snapshot
                .bindings
                .values()
                .any(|binding| binding.verify_regions.iter().any(|value| value == region))
        });
        if is_served {
            report(admitted);
        }
    }

    pub(crate) fn start_binding_refresher(&self) {
        self.refresh.start_binding_refresher();
    }

    async fn wait_for_binding_refresh(&self) {
        self.refresh.wait_for_binding_refresh().await;
    }
}

/// Bind the local Chat Completions adapter and serve its fixed route.
///
/// # Errors
/// Returns an error if the server stops with an I/O failure.
pub async fn serve(listener: TcpListener, state: BedrockRuntimeState) -> Result<(), &'static str> {
    state.start_binding_refresher();
    let app = Router::new()
        .route("/healthz", get(health))
        .route(BEDROCK_RUNTIME_PATH, any(handle_request))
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

async fn health(State(state): State<AppState>) -> StatusCode {
    if state.0.binding_snapshot_is_healthy().await {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

async fn handle_request(State(state): State<AppState>, request: Request<Body>) -> Response<Body> {
    match forward_request(state.0, request).await {
        Ok(response) => response,
        Err(error) => error.into_response(None),
    }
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
        let mut response = mantle_response(status, "application/json", Body::from(body));
        if let Some(revision) = binding_revision {
            if let Ok(value) = HeaderValue::from_str(&revision.to_string()) {
                response
                    .headers_mut()
                    .insert(MODEL_BINDING_REVISION_HEADER, value);
            }
        }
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

struct PreparedRequest {
    fields: Map<String, Value>,
    model: String,
    streaming: bool,
}

fn prepare_request_body(bytes: &[u8]) -> Result<PreparedRequest, Reject> {
    let value = parse_unique_json(bytes).map_err(|_| Reject::InvalidBody)?;
    let Value::Object(fields) = value else {
        return Err(Reject::InvalidBody);
    };
    let model = fields
        .get("model")
        .and_then(Value::as_str)
        .filter(|model| valid_model_id(model))
        .ok_or(Reject::InvalidBody)?
        .to_owned();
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
    let streaming = match fields.get("stream") {
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err(Reject::InvalidBody),
        None => false,
    };
    Ok(PreparedRequest {
        fields,
        model,
        streaming,
    })
}

fn parse_bindings_payload(
    bytes: &[u8],
    expected_network: &str,
) -> Result<BindingsSnapshot, &'static str> {
    let parsed = parse_bindings_envelope(
        bytes,
        expected_network,
        2,
        "registry Bedrock bindings contain a duplicate canonical model",
        parse_binding_row,
    )?;
    let bindings = parsed
        .bindings
        .into_iter()
        .filter_map(|(model, binding)| {
            (binding.endpoint == Endpoint::Runtime).then_some((
                model,
                ModelBinding {
                    provider: binding.provider,
                    model: binding.model,
                    upstream_model: binding.upstream_model,
                    response_model: binding.response_model,
                    region: binding.region,
                    verify_regions: binding.verify_regions,
                    retention_modes: binding.retention_modes,
                    revision: binding.revision,
                    api_format: binding.api_format,
                },
            ))
        })
        .collect();
    Ok(GenericBindingsSnapshot {
        network: parsed.network,
        revision: parsed.revision,
        bindings,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    Mantle,
    Runtime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiFormat {
    AnthropicMessages,
    OpenAiChat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedBinding {
    provider: String,
    model: String,
    upstream_model: String,
    response_model: String,
    region: String,
    verify_regions: Vec<String>,
    retention_modes: Vec<String>,
    revision: u64,
    endpoint: Endpoint,
    api_format: ApiFormat,
}

impl BindingRow for ParsedBinding {
    fn revision(&self) -> u64 {
        self.revision
    }
}

fn parse_binding_row(
    value: &Value,
    snapshot_revision: u64,
) -> Result<(String, ParsedBinding), &'static str> {
    let required = [
        "provider",
        "model",
        "endpoint",
        "api_format",
        "upstream_model",
        "response_model",
        "region",
        "verify_regions",
        "revision",
    ];
    let allowed = [
        "provider",
        "model",
        "endpoint",
        "api_format",
        "upstream_model",
        "response_model",
        "region",
        "verify_regions",
        "revision",
        "retention_modes",
    ];
    let row = value
        .as_object()
        .filter(|row| object_has_only_keys(row, &allowed, &required))
        .ok_or("registry Bedrock binding has an invalid shape")?;
    let provider = row
        .get("provider")
        .and_then(Value::as_str)
        .filter(|provider| valid_provider_id(provider))
        .ok_or("registry Bedrock binding has an invalid provider")?;
    let model = row
        .get("model")
        .and_then(Value::as_str)
        .filter(|model| valid_model_id(model))
        .ok_or("registry Bedrock binding has an invalid canonical model")?;
    let endpoint = parse_endpoint(row.get("endpoint"))?;
    let api_format = parse_api_format(row.get("api_format"))?;
    let upstream_model = row
        .get("upstream_model")
        .and_then(Value::as_str)
        .filter(|selector| match endpoint {
            Endpoint::Mantle => valid_bedrock_selector(selector),
            Endpoint::Runtime => valid_runtime_selector(selector),
        })
        .ok_or("registry Bedrock binding has an invalid selector")?;
    let retention_modes = match endpoint {
        Endpoint::Runtime => parse_retention_modes(row.get("retention_modes"))?,
        Endpoint::Mantle => {
            if row.contains_key("retention_modes") {
                return Err("registry Mantle binding must not include retention_modes");
            }
            Vec::new()
        }
    };
    let response_model = row
        .get("response_model")
        .and_then(Value::as_str)
        .filter(|model| valid_model_id(model))
        .ok_or("registry Bedrock binding has an invalid response identity")?;
    let region = row
        .get("region")
        .and_then(Value::as_str)
        .filter(|region| valid_region(region))
        .ok_or("registry Bedrock binding has an invalid region")?;
    let verify_regions = parse_verify_regions(row.get("verify_regions"), region)?;
    let revision = row
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|revision| *revision > 0 && *revision <= snapshot_revision)
        .ok_or("registry Bedrock binding has an invalid revision")?;
    validate_endpoint_contract(provider, endpoint, api_format, region)?;
    Ok((
        model.to_owned(),
        ParsedBinding {
            provider: provider.to_owned(),
            model: model.to_owned(),
            upstream_model: upstream_model.to_owned(),
            response_model: response_model.to_owned(),
            region: region.to_owned(),
            verify_regions,
            retention_modes,
            revision,
            endpoint,
            api_format,
        },
    ))
}

fn parse_retention_modes(value: Option<&Value>) -> Result<Vec<String>, &'static str> {
    let modes = value
        .and_then(Value::as_array)
        .filter(|modes| (1..=2).contains(&modes.len()))
        .ok_or("registry Runtime binding has invalid retention_modes")?;
    let mut validated = Vec::with_capacity(modes.len());
    for mode in modes {
        let mode = mode
            .as_str()
            .filter(|mode| matches!(*mode, "default" | "none"))
            .ok_or("registry Runtime binding has an unknown retention mode")?;
        validated.push(mode.to_owned());
    }
    if !valid_runtime_retention_modes(&validated) {
        return Err("registry Runtime binding has invalid retention_modes");
    }
    Ok(validated)
}

fn validate_endpoint_contract(
    provider: &str,
    endpoint: Endpoint,
    api_format: ApiFormat,
    region: &str,
) -> Result<(), &'static str> {
    if endpoint == Endpoint::Mantle
        && (provider != "anthropic"
            || api_format != ApiFormat::AnthropicMessages
            || region != "us-east-1")
    {
        return Err("registry Mantle binding does not meet the Mantle contract");
    }
    Ok(())
}

fn parse_endpoint(value: Option<&Value>) -> Result<Endpoint, &'static str> {
    match value.and_then(Value::as_str) {
        Some("mantle") => Ok(Endpoint::Mantle),
        Some("runtime") => Ok(Endpoint::Runtime),
        _ => Err("registry Bedrock binding has an invalid endpoint"),
    }
}

fn parse_api_format(value: Option<&Value>) -> Result<ApiFormat, &'static str> {
    match value.and_then(Value::as_str) {
        Some("anthropic_messages") => Ok(ApiFormat::AnthropicMessages),
        Some("openai_chat") => Ok(ApiFormat::OpenAiChat),
        _ => Err("registry Bedrock binding has an invalid API format"),
    }
}

fn parse_verify_regions(value: Option<&Value>, region: &str) -> Result<Vec<String>, &'static str> {
    let regions = value
        .and_then(Value::as_array)
        .filter(|regions| (1..=8).contains(&regions.len()))
        .ok_or("registry Bedrock binding has an invalid verification region list")?;
    let mut seen = BTreeSet::new();
    let mut validated = Vec::with_capacity(regions.len());
    for value in regions {
        let candidate = value
            .as_str()
            .filter(|candidate| valid_region(candidate))
            .ok_or("registry Bedrock binding has an invalid verification region")?;
        if !seen.insert(candidate) {
            return Err("registry Bedrock binding repeats a verification region");
        }
        validated.push(candidate.to_owned());
    }
    if !seen.contains(region) {
        return Err("registry Bedrock binding omits its inference region");
    }
    Ok(validated)
}

fn valid_provider_id(value: &str) -> bool {
    value.len() <= 20 && valid_model_id(value)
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
    let requested_revision = validate_execution_headers(request.headers(), Reject::Header)?;
    let bytes = to_bytes(request.into_body(), MAX_REQUEST_BODY)
        .await
        .map_err(|_| Reject::BodyTooLarge)?;
    let PreparedRequest {
        mut fields,
        model,
        streaming,
    } = prepare_request_body(&bytes)?;
    let mut shared = state.shared.read().await;
    let mut lookup = shared
        .bindings
        .current_binding(&model, requested_revision, Instant::now());
    if lookup.needs_refresh() {
        drop(shared);
        state.wait_for_binding_refresh().await;
        shared = state.shared.read().await;
        lookup = shared
            .bindings
            .current_binding(&model, requested_revision, Instant::now());
    }
    let binding = lookup.into_result()?;
    if binding.provider != "amazon" || binding.api_format != ApiFormat::OpenAiChat {
        return Err(Reject::UnsupportedModel);
    }
    if !binding_verification_is_current(&binding, &shared.verification_gate, TokioInstant::now()) {
        return Ok(Reject::VerificationNotCurrent.into_response(Some(binding.revision)));
    }
    fields.insert(
        "model".to_owned(),
        Value::String(binding.upstream_model.clone()),
    );
    let include_usage = fields
        .get("stream_options")
        .and_then(|options| options.get("include_usage"))
        == Some(&Value::Bool(true));
    let Ok(upstream_body) = serde_json::to_vec(&fields) else {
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
    let shared = state.shared.read().await;
    let current_binding = shared
        .bindings
        .current_binding(&model, requested_revision, Instant::now())
        .into_result()?;
    if current_binding != binding {
        return Err(Reject::BindingRevision);
    }
    if !binding_verification_is_current(
        &current_binding,
        &shared.verification_gate,
        TokioInstant::now(),
    ) {
        return Ok(Reject::VerificationNotCurrent.into_response(Some(binding.revision)));
    }
    drop(shared);
    let Ok(upstream) = state.client.execute(upstream_request).await else {
        return Ok(Reject::UpstreamTransport.into_response(Some(binding.revision)));
    };
    match finish_upstream_response(upstream, &binding, streaming, include_usage).await {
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
    let url = upstream_url(state, &binding.region)?;
    let host = url.host_str().ok_or(Reject::Upstream)?;
    let host = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let headers = vec![
        ("host".to_owned(), host),
        ("content-type".to_owned(), "application/json".to_owned()),
        ("accept".to_owned(), accept.to_owned()),
        (
            "user-agent".to_owned(),
            BEDROCK_RUNTIME_USER_AGENT.to_owned(),
        ),
    ];
    let signed_headers = sign_request_with_payload_checksum(&SigningRequest {
        access_key_id: &state.credentials.access_key_id,
        secret_access_key: &state.credentials.secret_access_key,
        method: "POST",
        uri: url.as_str(),
        headers: &headers,
        body,
        region: &binding.region,
        service: "bedrock",
        time: SystemTime::now(),
    })
    .map_err(|_| Reject::Upstream)?;
    let mut request = state.client.post(url);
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

fn upstream_url(state: &BedrockRuntimeState, region: &str) -> Result<Url, Reject> {
    #[cfg(test)]
    if let Some(url) = state.test_upstream_url.as_deref() {
        return Url::parse(url).map_err(|_| Reject::Upstream);
    }
    #[cfg(not(test))]
    let _ = state;
    runtime_url_for_region(region)
}

fn runtime_url_for_region(region: &str) -> Result<Url, Reject> {
    if !valid_region(region) {
        return Err(Reject::Upstream);
    }
    Url::parse(&format!(
        "https://bedrock-runtime.{region}.amazonaws.com{BEDROCK_RUNTIME_UPSTREAM_PATH}"
    ))
    .map_err(|_| Reject::Upstream)
}

async fn finish_upstream_response(
    upstream: reqwest::Response,
    binding: &ModelBinding,
    streaming: bool,
    include_usage: bool,
) -> Result<Response<Body>, Reject> {
    if upstream.status() != StatusCode::OK {
        return Err(upstream_rejection(upstream).await);
    }
    if streaming {
        finish_streaming_response(upstream, binding, include_usage).await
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
    include_usage: bool,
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
    let mut usage = if include_usage {
        StreamUsage::Required { received: false }
    } else {
        StreamUsage::Optional
    };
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

fn response_has_content_type(response: &reqwest::Response, expected: &str) -> bool {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(expected))
}

fn canonicalize_chat_response(
    bytes: &[u8],
    expected_model: &str,
    canonical_model: &str,
) -> Result<Vec<u8>, Reject> {
    let mut value = parse_unique_json(bytes).map_err(|_| Reject::Upstream)?;
    let object = value.as_object_mut().ok_or(Reject::Upstream)?;
    if object.get("model").and_then(Value::as_str) != Some(expected_model) {
        return Err(Reject::ModelIdentityMismatch);
    }
    if !check_chat_result(object)? {
        return Err(Reject::Upstream);
    }
    object.insert(
        "model".to_owned(),
        Value::String(canonical_model.to_owned()),
    );
    serde_json::to_vec(&value).map_err(|_| Reject::Upstream)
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

enum StreamUsage {
    Optional,
    Required { received: bool },
}

async fn prime_chat_stream(
    mut source: BoxBodyStream,
    expected_model: &str,
    canonical_model: &str,
    usage: &mut StreamUsage,
) -> Result<(Bytes, BytesMut, BoxBodyStream), Reject> {
    let mut output = Vec::new();
    let mut pending = BytesMut::new();
    let mut preamble_bytes = 0usize;
    loop {
        while let Some((frame_end, separator_end)) = find_chat_sse_frame(&pending) {
            if separator_end > MAX_STREAM_FRAME {
                return Err(Reject::Upstream);
            }
            let rewritten = rewrite_chat_sse_frame(
                &pending[..frame_end],
                expected_model,
                canonical_model,
                usage,
            )?;
            match rewritten {
                ChatSseFrame::Done | ChatSseFrame::ObjectWithoutModel => {
                    return Err(Reject::Upstream)
                }
                ChatSseFrame::Other => {
                    preamble_bytes = preamble_bytes.saturating_add(separator_end);
                    if preamble_bytes > MAX_STREAM_PREAMBLE {
                        return Err(Reject::Upstream);
                    }
                    let consumed = pending.split_to(separator_end).freeze();
                    output.extend_from_slice(&consumed);
                }
                ChatSseFrame::Model(frame) => {
                    let consumed = pending.split_to(separator_end).freeze();
                    output.extend_from_slice(&frame);
                    output.extend_from_slice(&consumed[frame_end..]);
                    return Ok((Bytes::from(output), pending, source));
                }
            }
        }
        if pending.len() > MAX_STREAM_FRAME {
            return Err(Reject::Upstream);
        }
        let Some(chunk) = source.next().await else {
            return Err(Reject::Upstream);
        };
        let chunk = chunk.map_err(|_| Reject::UpstreamTransport)?;
        pending.extend_from_slice(&chunk);
    }
}

enum ChatSseFrame {
    Other,
    ObjectWithoutModel,
    Model(Vec<u8>),
    Done,
}

fn check_chat_result(object: &Map<String, Value>) -> Result<bool, Reject> {
    if object.get("error").is_some_and(|error| !error.is_null())
        || object.get("type").and_then(Value::as_str) == Some("error")
    {
        return Err(Reject::Upstream);
    }
    match object.get("usage") {
        None | Some(Value::Null) => Ok(false),
        Some(usage) if valid_chat_usage(usage) => Ok(true),
        Some(_) => Err(Reject::Upstream),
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
        if matches!(usage, StreamUsage::Required { received: false }) {
            return Err(Reject::Upstream);
        }
        return Ok(ChatSseFrame::Done);
    }
    if data.is_empty() {
        return Ok(ChatSseFrame::Other);
    }
    let mut value = parse_unique_json(data).map_err(|_| Reject::Upstream)?;
    let object = value.as_object_mut().ok_or(Reject::Upstream)?;
    // Earlier counts cannot cover later deltas. Only the final JSON chunk
    // before [DONE] can satisfy a request for usage.
    let has_usage = check_chat_result(object)?;
    if let StreamUsage::Required { received } = usage {
        *received = has_usage;
    }
    if !object.contains_key("model") {
        return Ok(ChatSseFrame::ObjectWithoutModel);
    }
    if object.get("model").and_then(Value::as_str) != Some(expected_model) {
        return Err(Reject::ModelIdentityMismatch);
    }
    object.insert(
        "model".to_owned(),
        Value::String(canonical_model.to_owned()),
    );
    let rewritten = serde_json::to_vec(&value).map_err(|_| Reject::Upstream)?;
    let mut frame_with_model = Vec::with_capacity(frame.len() + rewritten.len());
    frame_with_model.extend_from_slice(&frame[..start]);
    frame_with_model.extend_from_slice(&rewritten);
    frame_with_model.extend_from_slice(&frame[end..]);
    Ok(ChatSseFrame::Model(frame_with_model))
}

fn data_payload_range(frame: &[u8]) -> Result<Option<(usize, usize)>, Reject> {
    let mut offset = 0usize;
    let mut found = None;
    while offset < frame.len() {
        let rest = &frame[offset..];
        let line_length = rest
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(rest.len(), |index| index + 1);
        let line = &rest[..line_length];
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if matches!(line, b"event: error" | b"event:error") {
            return Err(Reject::Upstream);
        }
        if line.starts_with(b"data:") {
            if found.is_some() {
                return Err(Reject::Upstream);
            }
            let leading_space = usize::from(line.get(5) == Some(&b' '));
            found = Some((offset + 5 + leading_space, offset + line.len()));
        }
        offset += line_length;
    }
    Ok(found)
}

struct ChatStreamState {
    source: BoxBodyStream,
    buffer: BytesMut,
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
            buffer,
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
                if let Some((frame_end, separator_end)) = find_chat_sse_frame(&state.buffer) {
                    if separator_end > MAX_STREAM_FRAME {
                        return Some(failed_chat_stream(state, invalid_stream_error()));
                    }
                    let Ok(rewritten) = rewrite_chat_sse_frame(
                        &state.buffer[..frame_end],
                        &state.expected_model,
                        &state.canonical_model,
                        &mut state.usage,
                    ) else {
                        return Some(failed_chat_stream(state, invalid_stream_error()));
                    };
                    if matches!(&rewritten, ChatSseFrame::Done) {
                        let output = state.buffer.split_to(separator_end).freeze();
                        if let Err(error) = clean_stream_end(&state.buffer, &mut state.source).await
                        {
                            return Some(failed_chat_stream(state, error));
                        }
                        state.finished = true;
                        return Some((Ok(output), state));
                    }
                    let output = match rewritten {
                        ChatSseFrame::Other | ChatSseFrame::ObjectWithoutModel => {
                            state.buffer.split_to(separator_end).freeze()
                        }
                        ChatSseFrame::Model(frame) => {
                            let consumed = state.buffer.split_to(separator_end).freeze();
                            let mut output = BytesMut::with_capacity(
                                frame.len() + consumed.len().saturating_sub(frame_end),
                            );
                            output.extend_from_slice(&frame);
                            output.extend_from_slice(&consumed[frame_end..]);
                            output.freeze()
                        }
                        ChatSseFrame::Done => {
                            return Some(failed_chat_stream(state, invalid_stream_error()))
                        }
                    };
                    return Some((Ok(output), state));
                }
                if state.buffer.len() > MAX_STREAM_FRAME {
                    return Some(failed_chat_stream(state, invalid_stream_error()));
                }
                match state.source.next().await {
                    Some(Ok(chunk)) => state.buffer.extend_from_slice(&chunk),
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

async fn clean_stream_end(pending: &[u8], source: &mut BoxBodyStream) -> Result<(), io::Error> {
    // Empty SSE lines dispatch no event, even across transport chunks.
    let empty_lines = |bytes: &[u8]| bytes.iter().all(|byte| matches!(byte, b'\r' | b'\n'));
    if !empty_lines(pending) {
        return Err(invalid_stream_error());
    }
    while let Some(chunk) = source.next().await {
        if !empty_lines(&chunk?) {
            return Err(invalid_stream_error());
        }
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "fixed local fixtures must fail hard when a test assumption is broken"
)]
mod tests {
    use super::*;
    use crate::bedrock_mantle::{EXACT_CANONICAL_NO_REPLAY_POLICY, EXECUTION_POLICY_HEADER};
    use axum::{body::to_bytes, http::HeaderMap};
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::oneshot,
    };
    use wiremock::{matchers::method, matchers::path, Mock, MockServer, ResponseTemplate};

    const MODEL: &str = "sample-model";
    const SELECTOR: &str = "global.amazon.sample-model";
    const RESPONSE_MODEL: &str = "raw-bedrock-model";
    const REGION: &str = "us-east-2";
    const REVISION: &str = "41";

    #[expect(
        clippy::too_many_arguments,
        reason = "the test fixture names each v2 binding row field explicitly"
    )]
    fn row(
        model: &str,
        endpoint: &str,
        api_format: &str,
        selector: &str,
        response_model: &str,
        region: &str,
        verify_regions: &[&str],
        revision: u64,
    ) -> Value {
        let mut row = json!({
            "provider": "amazon",
            "model": model,
            "endpoint": endpoint,
            "api_format": api_format,
            "upstream_model": selector,
            "response_model": response_model,
            "region": region,
            "verify_regions": verify_regions,
            "revision": revision,
        });
        if endpoint == "runtime" {
            row["retention_modes"] = json!(["none"]);
        }
        row
    }

    fn runtime_row() -> Value {
        row(
            MODEL,
            "runtime",
            "openai_chat",
            SELECTOR,
            RESPONSE_MODEL,
            REGION,
            &[REGION],
            41,
        )
    }

    fn payload(rows: Vec<Value>) -> Value {
        let bindings = rows.into_iter().collect::<Vec<_>>();
        json!({
            "schema_version": 2,
            "network": "mainnet",
            "revision": 41,
            "bindings": bindings,
        })
    }

    fn snapshot(rows: Vec<Value>) -> BindingsSnapshot {
        parse_bindings_payload(&payload(rows).to_string().into_bytes(), "mainnet")
            .expect("valid v2 binding snapshot")
    }

    fn request(body: &str, revision: &str) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri(BEDROCK_RUNTIME_PATH)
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

    fn test_state(server: &MockServer, rows: Vec<Value>) -> BedrockRuntimeState {
        let upstream = format!("{}{BEDROCK_RUNTIME_UPSTREAM_PATH}", server.uri());
        BedrockRuntimeState::for_test(&upstream, snapshot(rows))
    }

    async fn mount_response(server: &MockServer, status: u16, content_type: &str, body: &str) {
        Mock::given(method("POST"))
            .and(path(BEDROCK_RUNTIME_UPSTREAM_PATH))
            .respond_with(ResponseTemplate::new(status).set_body_raw(body.to_owned(), content_type))
            .mount(server)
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
        let alternate_selector = row(
            "selector-model",
            "runtime",
            "openai_chat",
            "vendor-profile.model:version",
            "selector-echo",
            REGION,
            &[REGION],
            40,
        );
        let mut mantle = row(
            "mantle-model",
            "mantle",
            "anthropic_messages",
            "anthropic.mantle-model-v1",
            "mantle-echo",
            "us-east-1",
            &["us-east-1"],
            40,
        );
        mantle["provider"] = json!("anthropic");
        let runtime_anthropic = row(
            "runtime-anthropic-format",
            "runtime",
            "anthropic_messages",
            SELECTOR,
            "another-echo",
            REGION,
            &[REGION],
            40,
        );
        let parsed = snapshot(vec![
            runtime_row(),
            alternate_selector,
            runtime_anthropic,
            mantle,
        ]);
        assert_eq!(parsed.revision, 41);
        assert_eq!(parsed.bindings.len(), 3);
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
        assert!(upstream
            .received_requests()
            .await
            .expect("requests")
            .is_empty());
    }

    #[tokio::test]
    async fn runtime_anthropic_binding_contributes_verification_but_not_chat_routing() {
        let upstream = MockServer::start().await;
        let mut runtime_anthropic = row(
            "runtime-anthropic-format",
            "runtime",
            "anthropic_messages",
            SELECTOR,
            "another-echo",
            REGION,
            &[REGION],
            40,
        );
        runtime_anthropic["provider"] = json!("anthropic");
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
        assert!(upstream
            .received_requests()
            .await
            .expect("upstream request count")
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
        let too_many = (0..=crate::bedrock_bindings::MAX_MODEL_BINDINGS)
            .map(|index| {
                row(
                    &format!("model-{index}"),
                    "runtime",
                    "openai_chat",
                    SELECTOR,
                    RESPONSE_MODEL,
                    REGION,
                    &[REGION],
                    41,
                )
            })
            .collect::<Vec<_>>();
        assert!(
            parse_bindings_payload(payload(too_many).to_string().as_bytes(), "mainnet").is_err()
        );
    }

    #[test]
    fn bindings_v2_rejects_malformed_mantle_contracts_and_duplicate_json() {
        let mut mantle = row(
            "mantle-model",
            "mantle",
            "anthropic_messages",
            "anthropic.mantle-model-v1",
            "mantle-echo",
            "us-east-1",
            &["us-east-1"],
            40,
        );
        mantle["provider"] = json!("anthropic");
        for (key, value) in [
            ("provider", json!("amazon")),
            ("api_format", json!("openai_chat")),
            ("region", json!("us-east-2")),
            ("upstream_model", json!("global.amazon.mantle-model")),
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
    async fn verification_inputs_intersect_retention_modes_per_region() {
        let upstream = MockServer::start().await;
        let mut allows_both = row(
            "allows-both",
            "runtime",
            "openai_chat",
            SELECTOR,
            RESPONSE_MODEL,
            REGION,
            &[REGION],
            41,
        );
        allows_both["retention_modes"] = json!(["default", "none"]);
        let mut default_only = row(
            "default-only",
            "runtime",
            "openai_chat",
            "us.amazon.default-only",
            RESPONSE_MODEL,
            REGION,
            &[REGION],
            41,
        );
        default_only["retention_modes"] = json!(["default"]);
        let state = test_state(&upstream, vec![allows_both, default_only]);

        let inputs = state.verification_inputs().await;
        let region = inputs.get(REGION).expect("region verification inputs");
        assert_eq!(region.selectors, vec![SELECTOR, "us.amazon.default-only"]);
        assert_eq!(region.retention_modes, vec!["default"]);
    }

    #[tokio::test]
    async fn verification_input_calculation_reports_an_empty_retention_intersection() {
        let upstream = MockServer::start().await;
        let mut default_only = row(
            "default-only",
            "runtime",
            "openai_chat",
            SELECTOR,
            RESPONSE_MODEL,
            REGION,
            &[REGION],
            41,
        );
        default_only["retention_modes"] = json!(["default"]);
        let mut none_only = row(
            "none-only",
            "runtime",
            "openai_chat",
            "us.amazon.none-only",
            RESPONSE_MODEL,
            REGION,
            &[REGION],
            41,
        );
        none_only["retention_modes"] = json!(["none"]);
        let state = test_state(&upstream, vec![default_only, none_only]);

        let inputs = state.verification_inputs().await;
        assert_eq!(
            inputs
                .get(REGION)
                .expect("region verification inputs")
                .retention_modes,
            Vec::<String>::new()
        );
    }

    #[tokio::test]
    async fn empty_intersection_rejects_snapshot_and_keeps_last_good_serving() {
        let upstream = MockServer::start().await;
        mount_response(
            &upstream,
            200,
            "application/json",
            &json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}})
                .to_string(),
        )
        .await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        let mut default_only = row(
            "default-only",
            "runtime",
            "openai_chat",
            SELECTOR,
            RESPONSE_MODEL,
            REGION,
            &[REGION],
            42,
        );
        default_only["retention_modes"] = json!(["default"]);
        let mut none_only = row(
            "none-only",
            "runtime",
            "openai_chat",
            "us.amazon.none-only",
            RESPONSE_MODEL,
            REGION,
            &[REGION],
            42,
        );
        none_only["retention_modes"] = json!(["none"]);
        let mut invalid = payload(vec![default_only, none_only]);
        invalid["revision"] = json!(42);
        let invalid = parse_bindings_payload(&invalid.to_string().into_bytes(), "mainnet")
            .expect("well-formed registry bindings");

        let result = state
            .shared
            .write()
            .await
            .apply_snapshot(invalid, Instant::now());
        assert_eq!(result, Err(EMPTY_RETENTION_INTERSECTION_ERROR));
        assert_eq!(
            health(State(AppState(state.clone()))).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let response = run_request(
            state.clone(),
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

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
        assert_eq!(health(State(AppState(state))).await, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn empty_intersection_without_a_snapshot_leaves_requests_unavailable() {
        let upstream = MockServer::start().await;
        let registry = MockServer::start().await;
        let mut default_only = row(
            "default-only",
            "runtime",
            "openai_chat",
            SELECTOR,
            RESPONSE_MODEL,
            REGION,
            &[REGION],
            42,
        );
        default_only["retention_modes"] = json!(["default"]);
        let mut none_only = row(
            "none-only",
            "runtime",
            "openai_chat",
            "us.amazon.none-only",
            RESPONSE_MODEL,
            REGION,
            &[REGION],
            42,
        );
        none_only["retention_modes"] = json!(["none"]);
        let mut invalid_payload = payload(vec![default_only, none_only]);
        invalid_payload["revision"] = json!(42);
        Mock::given(method("GET"))
            .and(path(BEDROCK_RUNTIME_BINDINGS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(invalid_payload.clone()))
            .mount(&registry)
            .await;
        let state = test_state(&upstream, vec![]).with_test_registry_url(&format!(
            "{}{BEDROCK_RUNTIME_BINDINGS_PATH}",
            registry.uri()
        ));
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
        assert_eq!(
            health(State(AppState(state))).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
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
        assert_eq!(validate_execution_headers(&headers, Reject::Header), Ok(41));
        let mut extra = headers.clone();
        extra.insert("x-ignored", HeaderValue::from_static("ignored"));
        assert_eq!(validate_execution_headers(&extra, Reject::Header), Ok(41));

        let mut missing_policy = headers.clone();
        missing_policy.remove(EXECUTION_POLICY_HEADER);
        assert_eq!(
            validate_execution_headers(&missing_policy, Reject::Header),
            Err(Reject::Header)
        );
        let mut wrong_policy = headers.clone();
        wrong_policy.insert(
            EXECUTION_POLICY_HEADER,
            HeaderValue::from_static("best-effort"),
        );
        assert_eq!(
            validate_execution_headers(&wrong_policy, Reject::Header),
            Err(Reject::Header)
        );
        let mut duplicate_policy = headers.clone();
        duplicate_policy.append(
            EXECUTION_POLICY_HEADER,
            HeaderValue::from_static(EXACT_CANONICAL_NO_REPLAY_POLICY),
        );
        assert_eq!(
            validate_execution_headers(&duplicate_policy, Reject::Header),
            Err(Reject::Header)
        );
        let mut missing_type = headers.clone();
        missing_type.remove(CONTENT_TYPE);
        assert_eq!(
            validate_execution_headers(&missing_type, Reject::Header),
            Err(Reject::Header)
        );
        let mut parameter_type = headers.clone();
        parameter_type.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert_eq!(
            validate_execution_headers(&parameter_type, Reject::Header),
            Err(Reject::Header)
        );
        let mut duplicate_type = headers.clone();
        duplicate_type.append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert_eq!(
            validate_execution_headers(&duplicate_type, Reject::Header),
            Err(Reject::Header)
        );
        let mut missing_revision = headers.clone();
        missing_revision.remove(MODEL_BINDING_REVISION_HEADER);
        assert_eq!(
            validate_execution_headers(&missing_revision, Reject::Header),
            Err(Reject::Header)
        );
        let mut duplicate_revision = headers.clone();
        duplicate_revision.append(
            MODEL_BINDING_REVISION_HEADER,
            HeaderValue::from_static("41"),
        );
        assert_eq!(
            validate_execution_headers(&duplicate_revision, Reject::Header),
            Err(Reject::Header)
        );
        let mut noncanonical_revision = headers.clone();
        noncanonical_revision.insert(
            MODEL_BINDING_REVISION_HEADER,
            HeaderValue::from_static("041"),
        );
        assert_eq!(
            validate_execution_headers(&noncanonical_revision, Reject::Header),
            Err(Reject::Header)
        );
        let mut zero_revision = headers;
        zero_revision.insert(MODEL_BINDING_REVISION_HEADER, HeaderValue::from_static("0"));
        assert_eq!(
            validate_execution_headers(&zero_revision, Reject::Header),
            Err(Reject::Header)
        );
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
        assert!(upstream
            .received_requests()
            .await
            .expect("upstream request count")
            .is_empty());
    }

    #[test]
    fn runtime_url_uses_only_the_binding_region() {
        let url = runtime_url_for_region("eu-west-1").expect("valid runtime region");
        assert_eq!(
            url.as_str(),
            "https://bedrock-runtime.eu-west-1.amazonaws.com/openai/v1/chat/completions"
        );
        assert!(runtime_url_for_region("us.east-1").is_err());
    }

    #[test]
    fn verification_gate_starts_closed_and_requires_both_tiers() {
        let mut gate = VerificationGate::default();
        let settings = BedrockVerificationSettings::default();
        let now = TokioInstant::now();
        assert!(!gate.region_is_fresh(REGION, now));
        gate.set_fast_verified_at(REGION, now);
        assert!(!gate.region_is_fresh(REGION, now));
        gate.set_full_verified_at(REGION, now);
        assert!(gate.region_is_fresh(REGION, now));
        assert!(!gate.region_is_fresh(REGION, now + settings.fast_freshness()));
        gate.set_fast_verified_at(REGION, now);
        assert!(!gate.region_is_fresh(REGION, now + settings.full_freshness()));
    }

    #[test]
    fn full_observation_does_not_replace_initial_fast_admission() {
        let mut gate = VerificationGate::default();
        let now = TokioInstant::now();
        gate.mark_fast_observed(REGION, now);
        gate.mark_full_verified(REGION, now, &[]);
        assert!(!gate.region_is_fresh(REGION, now));
        gate.mark_fast_verified(REGION, now);
        assert!(gate.region_is_fresh(REGION, now));
    }

    #[tokio::test]
    async fn binding_refresher_fetches_the_v2_registry_route() {
        let registry = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(BEDROCK_RUNTIME_BINDINGS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(payload(vec![runtime_row()])))
            .mount(&registry)
            .await;
        let upstream = MockServer::start().await;
        let state = test_state(&upstream, vec![runtime_row()]).with_test_registry_url(&format!(
            "{}{BEDROCK_RUNTIME_BINDINGS_PATH}",
            registry.uri()
        ));
        state
            .refresh_bindings()
            .await
            .expect("the fixed v2 registry document refreshes");
        let received = registry
            .received_requests()
            .await
            .expect("registry requests");
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].url.path(), BEDROCK_RUNTIME_BINDINGS_PATH);
    }

    #[tokio::test]
    async fn closed_verification_gate_returns_503_before_any_upstream_request() {
        let upstream = MockServer::start().await;
        mount_response(
            &upstream,
            200,
            "application/json",
            &json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}})
                .to_string(),
        )
        .await;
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
        assert!(upstream
            .received_requests()
            .await
            .expect("upstream request count")
            .is_empty());
    }

    /// A transient check error closes the region until both tiers pass a
    /// check started after it; a check already running does not reopen it.
    #[tokio::test]
    async fn a_suspended_region_reopens_only_after_both_tiers_pass_again() {
        let upstream = MockServer::start().await;
        mount_response(
            &upstream,
            200,
            "application/json",
            &json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}})
                .to_string(),
        )
        .await;
        let state = test_state(&upstream, vec![runtime_row()]);
        let now = TokioInstant::now();
        let back = |seconds| {
            now.checked_sub(Duration::from_secs(seconds))
                .expect("instant")
        };
        state.set_region_fresh(REGION, back(10)).await;
        let status = |state: BedrockRuntimeState| async move {
            run_request(
                state,
                request(&json!({"model":MODEL}).to_string(), REVISION),
            )
            .await
            .status()
        };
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
            assert!(times.fast_admitted && times.full_admitted);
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
        mount_response(
            &upstream,
            200,
            "application/json",
            &json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}})
                .to_string(),
        )
        .await;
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
        assert!(upstream
            .received_requests()
            .await
            .expect("upstream request count")
            .is_empty());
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
        mount_response(
            &upstream,
            200,
            "application/json",
            &json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}})
                .to_string(),
        )
        .await;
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
        assert!(upstream
            .received_requests()
            .await
            .expect("upstream request count")
            .is_empty());
    }

    #[tokio::test]
    async fn gate_cleared_during_request_preparation_returns_503_without_upstream_request() {
        let upstream = MockServer::start().await;
        mount_response(
            &upstream,
            200,
            "application/json",
            &json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}})
                .to_string(),
        )
        .await;
        let mut state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;
        state.test_clear_verification_after_request_preparation = true;

        let response = run_request(
            state,
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(upstream
            .received_requests()
            .await
            .expect("upstream request count")
            .is_empty());
    }

    #[tokio::test]
    async fn applied_snapshot_closes_new_region_and_keeps_existing_region_serving() {
        let upstream = MockServer::start().await;
        mount_response(
            &upstream,
            200,
            "application/json",
            &json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}})
                .to_string(),
        )
        .await;
        let state = test_state(&upstream, vec![runtime_row()]);
        let now = TokioInstant::now();
        state.set_region_fresh(REGION, now).await;
        let mut updates = state.subscribe_to_binding_snapshots().await;
        let updated = json!({
            "schema_version": 2,
            "network": "mainnet",
            "revision": 42,
            "bindings": [
                row(
                    MODEL,
                    "runtime",
                    "openai_chat",
                    SELECTOR,
                    RESPONSE_MODEL,
                    REGION,
                    &[REGION],
                    42,
                ),
                row(
                    "new-model",
                    "runtime",
                    "openai_chat",
                    "us.amazon.new-model",
                    RESPONSE_MODEL,
                    "us-west-2",
                    &["us-west-2"],
                    42,
                ),
            ],
        });
        let snapshot = parse_bindings_payload(&updated.to_string().into_bytes(), "mainnet")
            .expect("updated binding snapshot");
        state
            .shared
            .write()
            .await
            .apply_snapshot(snapshot, Instant::now())
            .expect("apply updated binding snapshot");
        assert!(updates.changed().await.is_ok());

        let inputs = state.verification_inputs().await;
        let main_region = inputs.get(REGION).expect("main region inputs");
        assert_eq!(main_region.selectors, vec![SELECTOR.to_owned()]);
        assert_eq!(main_region.retention_modes, vec!["none"]);
        let other_region = inputs.get("us-west-2").expect("new region inputs");
        assert_eq!(
            other_region.selectors,
            vec!["us.amazon.new-model".to_owned()]
        );
        let regions = inputs.keys().cloned().collect::<Vec<_>>();
        state.reconcile_verification_regions(&regions).await;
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
        assert!(upstream
            .received_requests()
            .await
            .expect("requests")
            .is_empty());

        mount_response(
            &upstream,
            200,
            "application/json",
            &json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}})
                .to_string(),
        )
        .await;
        state
            .mark_full_verified(REGION, TokioInstant::now(), &selectors, &Notify::new())
            .await;
        assert_eq!(status(state).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn new_selector_in_an_admitted_region_waits_for_full_evidence() {
        const NEW_MODEL: &str = "new-sample-model";
        const NEW_SELECTOR: &str = "us.amazon.sample-2.0";

        let upstream = MockServer::start().await;
        mount_response(
            &upstream,
            200,
            "application/json",
            &json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}})
                .to_string(),
        )
        .await;
        let state = test_state(&upstream, vec![runtime_row()]);
        state.set_region_fresh(REGION, TokioInstant::now()).await;

        let updated = json!({
            "schema_version": 2,
            "network": "mainnet",
            "revision": 42,
            "bindings": [
                runtime_row(),
                row(
                    NEW_MODEL,
                    "runtime",
                    "openai_chat",
                    NEW_SELECTOR,
                    RESPONSE_MODEL,
                    REGION,
                    &[REGION],
                    42,
                ),
            ],
        });
        let snapshot = parse_bindings_payload(&updated.to_string().into_bytes(), "mainnet")
            .expect("updated binding snapshot");
        state
            .shared
            .write()
            .await
            .apply_snapshot(snapshot, Instant::now())
            .expect("apply updated binding snapshot");

        let blocked = run_request(
            state.clone(),
            request(&json!({"model":NEW_MODEL}).to_string(), "42"),
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(upstream
            .received_requests()
            .await
            .expect("upstream requests before new selector verification")
            .is_empty());

        let existing = run_request(
            state.clone(),
            request(&json!({"model":MODEL}).to_string(), REVISION),
        )
        .await;
        assert_eq!(existing.status(), StatusCode::OK);

        let verified_selectors = vec![SELECTOR.to_owned(), NEW_SELECTOR.to_owned()];
        state
            .mark_full_verified(
                REGION,
                TokioInstant::now(),
                &verified_selectors,
                &Notify::new(),
            )
            .await;
        let served = run_request(
            state,
            request(&json!({"model":NEW_MODEL}).to_string(), "42"),
        )
        .await;
        assert_eq!(served.status(), StatusCode::OK);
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
        mount_response(
            &upstream,
            200,
            "application/json",
            &json!({"model":RESPONSE_MODEL,"usage":{"prompt_tokens":1,"completion_tokens":1}})
                .to_string(),
        )
        .await;
        let second = row(
            "stale-model",
            "runtime",
            "openai_chat",
            "us.amazon.stale-model",
            RESPONSE_MODEL,
            "us-west-2",
            &["us-west-2"],
            41,
        );
        let state = test_state(&upstream, vec![runtime_row(), second]);
        let now = TokioInstant::now();
        state.set_region_fresh(REGION, now).await;
        {
            let mut shared = state.shared.write().await;
            shared.verification_gate.set_fast_verified_at(
                "us-west-2",
                now - BedrockVerificationSettings::default().fast_freshness(),
            );
            shared
                .verification_gate
                .set_full_verified_at("us-west-2", now);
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
            prime_chat_stream(source, RESPONSE_MODEL, MODEL, &mut StreamUsage::Optional)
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
            prime_chat_stream(source, RESPONSE_MODEL, MODEL, &mut StreamUsage::Optional)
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
            prime_chat_stream(source, RESPONSE_MODEL, MODEL, &mut StreamUsage::Optional)
                .await
                .err(),
            Some(Reject::Upstream)
        );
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
                StreamUsage::Optional,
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
        let stream = format!("data: {{\"model\":\"{RESPONSE_MODEL}\"}}\n\r\ndata: [DONE]\r\n\n");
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
            prime_chat_stream(source, RESPONSE_MODEL, MODEL, &mut StreamUsage::Optional)
                .await
                .expect("valid prefix");
        let mut rest = transform_chat_stream(
            source,
            pending,
            RESPONSE_MODEL.to_owned(),
            MODEL.to_owned(),
            StreamUsage::Optional,
        );
        assert!(matches!(rest.next().await, Some(Err(_))));
        assert!(rest.next().await.is_none(), "no successful terminator");
    }

    #[tokio::test]
    async fn every_stream_model_is_rewritten_and_done_is_required() {
        let upstream = MockServer::start().await;
        let good = format!(
            "{}{}data: [DONE]\n\n",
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
            "stream_options": {"include_usage": true},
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
