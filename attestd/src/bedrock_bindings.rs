//! Shared registry binding cache and refresh plumbing for Bedrock adapters.

use std::{
    collections::BTreeMap,
    fmt::Debug,
    marker::PhantomData,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use axum::http::{header::CONTENT_TYPE, StatusCode};
use futures_util::StreamExt;
use rand::RngExt as _;
use reqwest::Client;
use serde_json::{Map, Value};
use tokio::{
    sync::{watch, RwLock},
    time::Instant as TokioInstant,
};

use crate::strict_json::parse_unique_json;

pub(crate) const MAX_BINDINGS_BODY: usize = 1024 * 1024;
pub(crate) const MAX_MODEL_BINDINGS: usize = 1024;
pub(crate) const MAX_MODEL_ID_BYTES: usize = 256;
pub(crate) const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
pub(crate) const BINDINGS_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
pub(crate) const BINDINGS_ON_DEMAND_MIN_INTERVAL: Duration = Duration::from_secs(3);
pub(crate) const BINDINGS_REFRESH_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const BINDINGS_RETRY_INITIAL_DELAY: Duration = Duration::from_secs(3);
pub(crate) const BINDINGS_RETRY_MAX_DELAY: Duration = Duration::from_secs(35);
pub(crate) const BINDINGS_FRESHNESS_TTL: Duration = Duration::from_mins(15);

const _: () = assert!(
    BINDINGS_REFRESH_TIMEOUT.as_millis()
        + BINDINGS_RETRY_MAX_DELAY.as_millis()
        + BINDINGS_RETRY_MAX_DELAY.as_millis() / 4
        < BINDINGS_REFRESH_INTERVAL.as_millis()
);

pub(crate) trait BindingRow: Clone + PartialEq + Eq + Debug + Send + Sync + 'static {
    fn revision(&self) -> u64;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BindingsSnapshot<R> {
    pub(crate) network: String,
    pub(crate) revision: u64,
    pub(crate) bindings: BTreeMap<String, R>,
}

#[derive(Clone)]
pub(crate) struct CachedBindings<R> {
    pub(crate) snapshot: BindingsSnapshot<R>,
    pub(crate) fetched_at: Instant,
}

pub(crate) struct BindingCache<R: BindingRow, E = BindingLookupFailure> {
    pub(crate) current: Option<CachedBindings<R>>,
    /// Retained across removals to prevent stale row revisions from returning.
    highest_binding: BTreeMap<String, R>,
    map_lookup_failure: fn(BindingLookupFailure) -> E,
}

impl<R: BindingRow, E: From<BindingLookupFailure>> Default for BindingCache<R, E> {
    fn default() -> Self {
        Self {
            current: None,
            highest_binding: BTreeMap::new(),
            map_lookup_failure: E::from,
        }
    }
}

impl<R: BindingRow, E: From<BindingLookupFailure>> BindingCache<R, E> {
    #[cfg(test)]
    pub(crate) fn with_snapshot(snapshot: BindingsSnapshot<R>, fetched_at: Instant) -> Self {
        let highest_binding = snapshot.bindings.clone();
        Self {
            current: Some(CachedBindings {
                snapshot,
                fetched_at,
            }),
            highest_binding,
            map_lookup_failure: E::from,
        }
    }

    pub(crate) fn apply(
        &mut self,
        snapshot: BindingsSnapshot<R>,
        now: Instant,
    ) -> Result<(), &'static str> {
        if let Some(current) = &self.current {
            if snapshot.revision < current.snapshot.revision {
                return Err("registry binding snapshot revision moved backwards");
            }
            if snapshot.revision == current.snapshot.revision {
                if snapshot != current.snapshot {
                    return Err("registry changed binding payload without advancing revision");
                }
                self.current = Some(CachedBindings {
                    snapshot,
                    fetched_at: now,
                });
                return Ok(());
            }

            for (model, previous) in &self.highest_binding {
                let Some(next) = snapshot.bindings.get(model) else {
                    continue;
                };
                if next.revision() < previous.revision() {
                    return Err("model binding revision moved backwards");
                }
                if next.revision() == previous.revision() && next != previous {
                    return Err("model binding changed without advancing its revision");
                }
                if !current.snapshot.bindings.contains_key(model)
                    && next.revision() <= previous.revision()
                {
                    return Err("removed model binding was re-added without a new revision");
                }
            }
        }

        for (model, binding) in &snapshot.bindings {
            self.highest_binding.insert(model.clone(), binding.clone());
        }
        self.current = Some(CachedBindings {
            snapshot,
            fetched_at: now,
        });
        Ok(())
    }

    pub(crate) fn current_binding(
        &self,
        model: &str,
        expected_revision: u64,
        now: Instant,
    ) -> BindingLookup<R, E> {
        let map_lookup_failure = self.map_lookup_failure;
        let Some(cached) = self.current.as_ref() else {
            return BindingLookup::refresh(BindingLookupFailure::Unavailable, map_lookup_failure);
        };
        let binding = cached.snapshot.bindings.get(model);
        if binding.is_some_and(|binding| expected_revision < binding.revision()) {
            return BindingLookup::behind(map_lookup_failure);
        }
        if now.saturating_duration_since(cached.fetched_at) > BINDINGS_FRESHNESS_TTL {
            return BindingLookup::refresh(BindingLookupFailure::Unavailable, map_lookup_failure);
        }
        let Some(binding) = binding else {
            return BindingLookup::refresh(
                BindingLookupFailure::UnsupportedModel,
                map_lookup_failure,
            );
        };
        if binding.revision() != expected_revision {
            return BindingLookup::refresh(
                BindingLookupFailure::RevisionMismatch,
                map_lookup_failure,
            );
        }
        BindingLookup::ready(binding.clone(), map_lookup_failure)
    }
}

pub(crate) trait BindingStore<R: BindingRow>: Send + Sync + 'static {
    fn apply_snapshot(
        &mut self,
        snapshot: BindingsSnapshot<R>,
        now: Instant,
    ) -> Result<(), &'static str>;
}

impl<R, E> BindingStore<R> for BindingCache<R, E>
where
    R: BindingRow,
    E: From<BindingLookupFailure> + 'static,
{
    fn apply_snapshot(
        &mut self,
        snapshot: BindingsSnapshot<R>,
        now: Instant,
    ) -> Result<(), &'static str> {
        self.apply(snapshot, now)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindingLookupFailure {
    Unavailable,
    UnsupportedModel,
    RevisionMismatch,
}

enum BindingLookupState<R> {
    Ready(R),
    Behind,
    Refresh(BindingLookupFailure),
}

pub(crate) struct BindingLookup<R, E> {
    state: BindingLookupState<R>,
    map_lookup_failure: fn(BindingLookupFailure) -> E,
}

impl<R, E> BindingLookup<R, E> {
    fn ready(binding: R, map_lookup_failure: fn(BindingLookupFailure) -> E) -> Self {
        Self {
            state: BindingLookupState::Ready(binding),
            map_lookup_failure,
        }
    }

    fn behind(map_lookup_failure: fn(BindingLookupFailure) -> E) -> Self {
        Self {
            state: BindingLookupState::Behind,
            map_lookup_failure,
        }
    }

    fn refresh(
        failure: BindingLookupFailure,
        map_lookup_failure: fn(BindingLookupFailure) -> E,
    ) -> Self {
        Self {
            state: BindingLookupState::Refresh(failure),
            map_lookup_failure,
        }
    }

    pub(crate) fn needs_refresh(&self) -> bool {
        matches!(self.state, BindingLookupState::Refresh(_))
    }

    pub(crate) fn into_result(self) -> Result<R, E> {
        match self.state {
            BindingLookupState::Ready(binding) => Ok(binding),
            BindingLookupState::Behind => Err((self.map_lookup_failure)(
                BindingLookupFailure::RevisionMismatch,
            )),
            BindingLookupState::Refresh(failure) => Err((self.map_lookup_failure)(failure)),
        }
    }
}

pub(crate) fn next_delay(failures: u32, jitter_fraction: f64) -> Duration {
    debug_assert!((0.0..=1.0).contains(&jitter_fraction));

    let shift = failures.saturating_sub(1);
    let base_seconds = BINDINGS_RETRY_INITIAL_DELAY
        .as_secs()
        .checked_shl(shift)
        .unwrap_or(u64::MAX)
        .min(BINDINGS_RETRY_MAX_DELAY.as_secs());
    let base = Duration::from_secs(base_seconds);
    base.saturating_add(base.mul_f64(jitter_fraction / 4.0))
}

/// Return the only registry origins permitted by the measured network literal.
pub(crate) fn registry_url_for_network(network: &str) -> Option<&'static str> {
    match network {
        "mainnet" => Some("https://registry.saygm.com"),
        "testnet" => Some("https://test-registry.saygm.com"),
        _ => None,
    }
}

pub(crate) async fn read_bounded_registry_body(
    response: reqwest::Response,
) -> Result<Vec<u8>, &'static str> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_BINDINGS_BODY as u64)
    {
        return Err("registry binding response exceeds the size limit");
    }
    let mut body = Vec::new();
    let mut source = response.bytes_stream();
    while let Some(chunk) = source.next().await {
        let chunk = chunk.map_err(|_| "registry binding response body failed")?;
        if body.len().saturating_add(chunk.len()) > MAX_BINDINGS_BODY {
            return Err("registry binding response exceeds the size limit");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub(crate) fn parse_bindings_envelope<R>(
    bytes: &[u8],
    expected_network: &str,
    expected_schema_version: u64,
    duplicate_model_error: &'static str,
    mut parse_row: impl FnMut(&Value, u64) -> Result<(String, R), &'static str>,
) -> Result<BindingsSnapshot<R>, &'static str> {
    let value =
        parse_unique_json(bytes).map_err(|_| "registry binding response is invalid JSON")?;
    let object = value
        .as_object()
        .filter(|object| {
            object_has_only_keys(
                object,
                &["schema_version", "network", "revision", "bindings"],
            )
        })
        .ok_or("registry binding response has an invalid envelope")?;
    if object.get("schema_version").and_then(Value::as_u64) != Some(expected_schema_version) {
        return Err("registry binding schema version is unsupported");
    }
    let network = object
        .get("network")
        .and_then(Value::as_str)
        .ok_or("registry binding response has no network")?;
    if network != expected_network {
        return Err("registry binding response is for a different network");
    }
    let revision = object
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|revision| *revision <= MAX_SAFE_INTEGER)
        .ok_or("registry binding response has an invalid revision")?;
    let rows = object
        .get("bindings")
        .and_then(Value::as_array)
        .filter(|rows| rows.len() <= MAX_MODEL_BINDINGS)
        .ok_or("registry binding response has an invalid binding list")?;

    let mut bindings = BTreeMap::new();
    for row in rows {
        let (model, binding) = parse_row(row, revision)?;
        if bindings.insert(model, binding).is_some() {
            return Err(duplicate_model_error);
        }
    }

    Ok(BindingsSnapshot {
        network: network.to_owned(),
        revision,
        bindings,
    })
}

pub(crate) fn object_has_only_keys(object: &Map<String, Value>, allowed: &[&str]) -> bool {
    object.keys().all(|key| allowed.contains(&key.as_str()))
        && allowed.iter().all(|key| object.contains_key(*key))
}

pub(crate) fn valid_model_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_MODEL_ID_BYTES
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum BindingRefreshStatus {
    InFlight {
        generation: u64,
        deadline: TokioInstant,
    },
    FailureBackoff {
        generation: u64,
        until: TokioInstant,
    },
    OnDemandGap {
        generation: u64,
        until: TokioInstant,
    },
}

impl BindingRefreshStatus {
    pub(crate) fn generation(self) -> u64 {
        match self {
            Self::InFlight { generation, .. }
            | Self::FailureBackoff { generation, .. }
            | Self::OnDemandGap { generation, .. } => generation,
        }
    }
}

pub(crate) type BindingPayloadParser<R> =
    fn(&[u8], &str) -> Result<BindingsSnapshot<R>, &'static str>;

struct BindingRefresher<R: BindingRow, S: BindingStore<R>> {
    client: Client,
    registry_network: String,
    registry_url: String,
    parse_payload: BindingPayloadParser<R>,
    bindings: Arc<RwLock<S>>,
}

impl<R, S> Clone for BindingRefresher<R, S>
where
    R: BindingRow,
    S: BindingStore<R>,
{
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            registry_network: self.registry_network.clone(),
            registry_url: self.registry_url.clone(),
            parse_payload: self.parse_payload,
            bindings: self.bindings.clone(),
        }
    }
}

impl<R, S> BindingRefresher<R, S>
where
    R: BindingRow,
    S: BindingStore<R>,
{
    async fn refresh_bindings(&self) -> Result<(), &'static str> {
        let response = self
            .client
            .get(&self.registry_url)
            .timeout(BINDINGS_REFRESH_TIMEOUT)
            .send()
            .await
            .map_err(|_| "fixed registry binding fetch failed")?;
        if response.status() != StatusCode::OK {
            return Err("fixed registry binding fetch returned a non-200 status");
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !content_type
            .split(';')
            .next()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
        {
            return Err("fixed registry binding response is not JSON");
        }
        let body = read_bounded_registry_body(response).await?;
        let snapshot = (self.parse_payload)(&body, &self.registry_network)?;
        self.bindings
            .write()
            .await
            .apply_snapshot(snapshot, Instant::now())
    }
}

pub(crate) struct BindingRefreshControl<
    R: BindingRow,
    E: From<BindingLookupFailure> + 'static = BindingLookupFailure,
    S: BindingStore<R> = BindingCache<R, E>,
> {
    refresher: BindingRefresher<R, S>,
    error_type: PhantomData<fn() -> E>,
    refresh_task_started: Arc<OnceLock<()>>,
    pub(crate) refresh_nudge: watch::Sender<u64>,
    pub(crate) refresh_status: watch::Sender<BindingRefreshStatus>,
}

impl<R, E, S> Clone for BindingRefreshControl<R, E, S>
where
    R: BindingRow,
    E: From<BindingLookupFailure>,
    S: BindingStore<R>,
{
    fn clone(&self) -> Self {
        Self {
            refresher: self.refresher.clone(),
            error_type: PhantomData,
            refresh_task_started: self.refresh_task_started.clone(),
            refresh_nudge: self.refresh_nudge.clone(),
            refresh_status: self.refresh_status.clone(),
        }
    }
}

impl<R, E, S> BindingRefreshControl<R, E, S>
where
    R: BindingRow,
    E: From<BindingLookupFailure> + 'static,
    S: BindingStore<R>,
{
    pub(crate) fn new(
        client: Client,
        registry_network: String,
        registry_origin: &str,
        registry_path: &str,
        bindings: Arc<RwLock<S>>,
        parse_payload: BindingPayloadParser<R>,
    ) -> Self {
        let (refresh_nudge, _) = watch::channel(0);
        let (refresh_status, _) = watch::channel(BindingRefreshStatus::OnDemandGap {
            generation: 0,
            until: TokioInstant::now(),
        });
        Self {
            refresher: BindingRefresher {
                client,
                registry_network,
                registry_url: format!("{registry_origin}{registry_path}"),
                parse_payload,
                bindings,
            },
            error_type: PhantomData,
            refresh_task_started: Arc::new(OnceLock::new()),
            refresh_nudge,
            refresh_status,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_registry_url(&mut self, url: &str) {
        self.refresher.registry_url = url.to_owned();
    }

    #[cfg(test)]
    pub(crate) async fn refresh_bindings(&self) -> Result<(), &'static str> {
        self.refresher.refresh_bindings().await
    }

    pub(crate) fn start_binding_refresher(&self) {
        self.refresh_task_started.get_or_init(|| {
            let refresher = self.refresher.clone();
            let nudge = self.refresh_nudge.subscribe();
            let status = self.refresh_status.clone();
            tokio::spawn(run_binding_refresher(refresher, nudge, status));
        });
    }

    pub(crate) async fn wait_for_binding_refresh(&self) {
        let mut status = self.refresh_status.subscribe();
        self.start_binding_refresher();
        let initial = *status.borrow_and_update();
        let generation = initial.generation();
        let now = TokioInstant::now();
        let deadline = match initial {
            BindingRefreshStatus::InFlight { deadline, .. } => deadline,
            BindingRefreshStatus::FailureBackoff { until, .. } if now < until => {
                return;
            }
            BindingRefreshStatus::OnDemandGap { until, .. } => {
                until.max(now) + BINDINGS_REFRESH_TIMEOUT
            }
            BindingRefreshStatus::FailureBackoff { .. } => now + BINDINGS_REFRESH_TIMEOUT,
        };
        let _ = tokio::time::timeout_at(deadline, async {
            loop {
                let current = *status.borrow_and_update();
                if current.generation() != generation {
                    return;
                }
                let should_nudge = match current {
                    BindingRefreshStatus::InFlight { .. } => false,
                    BindingRefreshStatus::FailureBackoff { until, .. }
                        if TokioInstant::now() < until =>
                    {
                        return;
                    }
                    BindingRefreshStatus::OnDemandGap { until, .. }
                        if TokioInstant::now() < until =>
                    {
                        tokio::select! {
                            () = tokio::time::sleep_until(until) => {}
                            changed = status.changed() => {
                                if changed.is_err() {
                                    return;
                                }
                            }
                        }
                        continue;
                    }
                    BindingRefreshStatus::FailureBackoff { .. }
                    | BindingRefreshStatus::OnDemandGap { .. } => true,
                };
                if should_nudge {
                    self.refresh_nudge
                        .send_modify(|requested| *requested = (*requested).max(generation));
                }
                if status.changed().await.is_err() {
                    return;
                }
            }
        })
        .await;
    }
}

async fn run_binding_refresher<R, S>(
    refresher: BindingRefresher<R, S>,
    mut nudge: watch::Receiver<u64>,
    status: watch::Sender<BindingRefreshStatus>,
) where
    R: BindingRow,
    S: BindingStore<R>,
{
    let mut consecutive_failures = 0_u32;
    let mut last_completed_at = None;
    let mut next_attempt_at = None;
    let mut current_generation = status.borrow().generation();
    let mut nudge_pending = false;

    loop {
        if nudge.has_changed().unwrap_or(false) {
            let requested_generation = *nudge.borrow_and_update();
            nudge_pending = requested_generation >= current_generation;
        }

        let now = TokioInstant::now();
        let periodic_at = next_attempt_at.unwrap_or(now);
        let demand_at = nudge_pending.then(|| {
            let min_interval_at = last_completed_at.map_or(now, |last_completed_at| {
                last_completed_at + BINDINGS_ON_DEMAND_MIN_INTERVAL
            });
            let backoff_at = if consecutive_failures > 0 {
                next_attempt_at.unwrap_or(now)
            } else {
                now
            };
            min_interval_at.max(backoff_at)
        });
        let wake_at = demand_at.map_or(periodic_at, |demand_at| periodic_at.min(demand_at));

        if now < wake_at {
            tokio::select! {
                () = tokio::time::sleep_until(wake_at) => {}
                changed = nudge.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let requested_generation = *nudge.borrow_and_update();
                    nudge_pending = requested_generation >= current_generation;
                    continue;
                }
            }
        }

        let now = TokioInstant::now();
        let periodic_due = next_attempt_at.is_none_or(|next_attempt_at| now >= next_attempt_at);
        let demand_due = demand_at.is_some_and(|demand_at| now >= demand_at);
        if !periodic_due && !demand_due {
            continue;
        }

        let _ = nudge.borrow_and_update();
        status.send_replace(BindingRefreshStatus::InFlight {
            generation: current_generation,
            deadline: now + BINDINGS_REFRESH_TIMEOUT,
        });
        let result = refresher.refresh_bindings().await;
        let completed_at = TokioInstant::now();
        last_completed_at = Some(completed_at);
        let delay = if result.is_ok() {
            consecutive_failures = 0;
            BINDINGS_REFRESH_INTERVAL
        } else {
            consecutive_failures = consecutive_failures.saturating_add(1);
            next_delay(consecutive_failures, rand::rng().random::<f64>())
        };
        let next_attempt = completed_at + delay;
        next_attempt_at = Some(next_attempt);
        current_generation = current_generation.wrapping_add(1);
        let next_status = if result.is_ok() {
            BindingRefreshStatus::OnDemandGap {
                generation: current_generation,
                until: completed_at + BINDINGS_ON_DEMAND_MIN_INTERVAL,
            }
        } else {
            BindingRefreshStatus::FailureBackoff {
                generation: current_generation,
                until: next_attempt,
            }
        };
        status.send_replace(next_status);
        nudge_pending = *nudge.borrow_and_update() >= current_generation;
        if let Err(error) = result {
            tracing::warn!(error, "Bedrock model bindings refresh was rejected");
        }
    }
}
