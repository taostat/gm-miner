//! Shared registry binding cache and refresh plumbing for Bedrock adapters.

use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use axum::http::{header::CONTENT_TYPE, StatusCode};
use futures_util::StreamExt;
use gm_bedrock_verify::{parse_bindings_v2, runtime_verification_inputs, RegionVerificationInputs};
pub(crate) use gm_bedrock_verify::{
    BedrockBindingV2 as ModelBinding, BedrockBindingsV2 as BindingsSnapshot,
};
use rand::RngExt as _;
use reqwest::Client;
use tokio::{
    sync::{watch, RwLock, RwLockReadGuard},
    time::Instant as TokioInstant,
};

pub(crate) const MAX_BINDINGS_BODY: usize = 1024 * 1024;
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

#[derive(Clone)]
pub(crate) struct CachedBindings {
    pub(crate) snapshot: BindingsSnapshot,
    pub(crate) fetched_at: Instant,
}

#[derive(Default)]
pub(crate) struct BindingCache {
    pub(crate) current: Option<CachedBindings>,
    /// Retained across removals to prevent stale row revisions from returning.
    highest_binding: BTreeMap<String, ModelBinding>,
}

impl BindingCache {
    /// Compare complete v2 rows across endpoint changes before either adapter
    /// uses the new snapshot. A rejection refreshes only the last good snapshot.
    pub(crate) fn install(
        &mut self,
        snapshot: BindingsSnapshot,
        now: Instant,
    ) -> Result<BTreeMap<String, RegionVerificationInputs>, &'static str> {
        runtime_verification_inputs(snapshot.bindings.values())
            .and_then(|inputs| self.apply(snapshot, now).map(|()| inputs))
            .inspect_err(|_| self.renew_freshness(now))
    }

    #[cfg(test)]
    pub(crate) fn with_snapshot(snapshot: BindingsSnapshot, fetched_at: Instant) -> Self {
        let highest_binding = snapshot.bindings.clone();
        Self {
            current: Some(CachedBindings {
                snapshot,
                fetched_at,
            }),
            highest_binding,
        }
    }

    pub(crate) fn apply(
        &mut self,
        snapshot: BindingsSnapshot,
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
                if next.revision < previous.revision {
                    return Err("model binding revision moved backwards");
                }
                if next.revision == previous.revision && next != previous {
                    return Err("model binding changed without advancing its revision");
                }
                if !current.snapshot.bindings.contains_key(model)
                    && next.revision <= previous.revision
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

    pub(crate) fn renew_freshness(&mut self, now: Instant) {
        if let Some(current) = &mut self.current {
            current.fetched_at = now;
        }
    }

    pub(crate) fn current_binding(
        &self,
        model: &str,
        expected_revision: u64,
        now: Instant,
    ) -> BindingLookup {
        let Some(cached) = self.current.as_ref() else {
            return BindingLookup::Refresh(BindingLookupFailure::Unavailable);
        };
        let binding = cached.snapshot.bindings.get(model);
        if binding.is_some_and(|binding| expected_revision < binding.revision) {
            return BindingLookup::Behind;
        }
        if now.saturating_duration_since(cached.fetched_at) > BINDINGS_FRESHNESS_TTL {
            return BindingLookup::Refresh(BindingLookupFailure::Unavailable);
        }
        let Some(binding) = binding else {
            return BindingLookup::Refresh(BindingLookupFailure::UnsupportedModel);
        };
        if binding.revision != expected_revision {
            return BindingLookup::Refresh(BindingLookupFailure::RevisionMismatch);
        }
        BindingLookup::Ready(binding.clone())
    }
}

pub(crate) trait BindingStore: Send + Sync + 'static {
    fn cache(&self) -> &BindingCache;

    fn apply_snapshot(
        &mut self,
        snapshot: BindingsSnapshot,
        now: Instant,
    ) -> Result<(), &'static str>;

    fn rejected_payload(&mut self, now: Instant);
}

impl BindingStore for BindingCache {
    fn cache(&self) -> &BindingCache {
        self
    }

    fn apply_snapshot(
        &mut self,
        snapshot: BindingsSnapshot,
        now: Instant,
    ) -> Result<(), &'static str> {
        self.install(snapshot, now).map(|_| ())
    }

    fn rejected_payload(&mut self, now: Instant) {
        self.renew_freshness(now);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindingLookupFailure {
    Unavailable,
    UnsupportedModel,
    RevisionMismatch,
}

pub(crate) enum BindingLookup {
    Ready(ModelBinding),
    Behind,
    Refresh(BindingLookupFailure),
}

impl BindingLookup {
    fn needs_refresh(&self) -> bool {
        matches!(self, Self::Refresh(_))
    }

    pub(crate) fn into_result<E: From<BindingLookupFailure>>(self) -> Result<ModelBinding, E> {
        match self {
            Self::Ready(binding) => Ok(binding),
            Self::Behind => Err(E::from(BindingLookupFailure::RevisionMismatch)),
            Self::Refresh(failure) => Err(E::from(failure)),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoundedBodyError {
    TooLarge,
    Transport,
}

pub(crate) fn response_has_content_type(response: &reqwest::Response, expected: &str) -> bool {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(expected))
}

pub(crate) async fn read_bounded_body(
    response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, BoundedBodyError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(BoundedBodyError::TooLarge);
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| BoundedBodyError::Transport)?;
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(BoundedBodyError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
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

struct BindingRefresher<S: BindingStore> {
    client: Client,
    registry_network: String,
    registry_url: String,
    bindings: Arc<RwLock<S>>,
    parser: fn(&[u8], &str) -> Result<BindingsSnapshot, &'static str>,
}

impl<S> Clone for BindingRefresher<S>
where
    S: BindingStore,
{
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            registry_network: self.registry_network.clone(),
            registry_url: self.registry_url.clone(),
            bindings: self.bindings.clone(),
            parser: self.parser,
        }
    }
}

impl<S> BindingRefresher<S>
where
    S: BindingStore,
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
        if !response_has_content_type(&response, "application/json") {
            return Err("fixed registry binding response is not JSON");
        }
        let parsed = match read_bounded_body(response, MAX_BINDINGS_BODY).await {
            Ok(body) => (self.parser)(&body, &self.registry_network),
            Err(BoundedBodyError::TooLarge) => {
                Err("registry binding response exceeds the size limit")
            }
            Err(BoundedBodyError::Transport) => {
                return Err("registry binding response body failed")
            }
        };
        let snapshot = match parsed {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.bindings.write().await.rejected_payload(Instant::now());
                return Err(error);
            }
        };
        self.bindings
            .write()
            .await
            .apply_snapshot(snapshot, Instant::now())
    }
}

pub(crate) struct BindingRefreshControl<S: BindingStore = BindingCache> {
    refresher: BindingRefresher<S>,
    refresh_task_started: Arc<OnceLock<()>>,
    pub(crate) refresh_nudge: watch::Sender<u64>,
    pub(crate) refresh_status: watch::Sender<BindingRefreshStatus>,
}

impl<S> Clone for BindingRefreshControl<S>
where
    S: BindingStore,
{
    fn clone(&self) -> Self {
        Self {
            refresher: self.refresher.clone(),
            refresh_task_started: self.refresh_task_started.clone(),
            refresh_nudge: self.refresh_nudge.clone(),
            refresh_status: self.refresh_status.clone(),
        }
    }
}

impl<S> BindingRefreshControl<S>
where
    S: BindingStore,
{
    pub(crate) fn new(
        client: Client,
        registry_network: String,
        registry_url: String,
        bindings: Arc<RwLock<S>>,
    ) -> Self {
        Self::new_with_parser(
            client,
            registry_network,
            registry_url,
            bindings,
            parse_bindings_v2,
        )
    }

    pub(crate) fn new_with_parser(
        client: Client,
        registry_network: String,
        registry_url: String,
        bindings: Arc<RwLock<S>>,
        parser: fn(&[u8], &str) -> Result<BindingsSnapshot, &'static str>,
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
                registry_url,
                bindings,
                parser,
            },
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

    /// Keep the resolved row and its admission state under the same read lock.
    pub(crate) async fn resolve_binding(
        &self,
        model: &str,
        revision: u64,
    ) -> Result<(ModelBinding, RwLockReadGuard<'_, S>), BindingLookupFailure> {
        let bindings = &self.refresher.bindings;
        let mut shared = bindings.read().await;
        let mut lookup = shared
            .cache()
            .current_binding(model, revision, Instant::now());
        if lookup.needs_refresh() {
            drop(shared);
            self.wait_for_binding_refresh().await;
            shared = bindings.read().await;
            lookup = shared
                .cache()
                .current_binding(model, revision, Instant::now());
        }
        Ok((lookup.into_result::<BindingLookupFailure>()?, shared))
    }

    async fn wait_for_binding_refresh(&self) {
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

async fn run_binding_refresher<S>(
    refresher: BindingRefresher<S>,
    mut nudge: watch::Receiver<u64>,
    status: watch::Sender<BindingRefreshStatus>,
) where
    S: BindingStore,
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
