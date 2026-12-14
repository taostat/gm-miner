//! Periodic regional verification for the Bedrock Runtime adapter.

use std::{
    collections::BTreeMap,
    future::Future,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
#[cfg(test)]
use gm_bedrock_verify::VerificationError;
use gm_bedrock_verify::{
    classify_verification_error, BedrockCredentials, BedrockVerifier, OnIncomplete,
    VerificationFailureKind, VERIFY_OVERLAP,
};
use tokio::{
    sync::{mpsc, watch, Mutex, Notify},
    task::JoinHandle,
    time::{self, Instant, Interval, MissedTickBehavior},
};

use crate::bedrock_runtime::{BedrockRuntimeState, RegionVerificationInputs};

const DEFAULT_FAST_INTERVAL_SECS: u64 = 15;
const MIN_FAST_INTERVAL_SECS: u64 = 5;
const MAX_FAST_INTERVAL_SECS: u64 = 15;
const DEFAULT_FULL_INTERVAL_SECS: u64 = 240;
const MIN_FULL_INTERVAL_SECS: u64 = 60;
const MAX_FULL_INTERVAL_SECS: u64 = 240;
const DEFAULT_TRANSIENT_FAILURE_LIMIT: u32 = 3;
const MIN_TRANSIENT_FAILURE_LIMIT: u32 = 1;
const FULL_FRESHNESS_SLACK_SECS: u64 = 60;
const MIN_CHANGE_HISTORY_WINDOW_SECS: u64 = 60 * 60;
const CHANGE_HISTORY_MARGIN_SECS: u64 = 30 * 60;
const MAX_RETRY_DELAY_SECS: u64 = 30;

const FAST_INTERVAL_ENV: &str = "GM_BEDROCK_FAST_VERIFY_INTERVAL_SECS";
const FULL_INTERVAL_ENV: &str = "GM_BEDROCK_VERIFY_INTERVAL_SECS";
const TRANSIENT_LIMIT_ENV: &str = "GM_BEDROCK_VERIFY_TRANSIENT_FAILURE_LIMIT";

/// Runtime verification polling and evidence freshness settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BedrockVerificationSettings {
    pub(crate) fast_interval: Duration,
    pub(crate) full_interval: Duration,
    pub(crate) transient_failure_limit: u32,
}

impl Default for BedrockVerificationSettings {
    fn default() -> Self {
        Self {
            fast_interval: Duration::from_secs(DEFAULT_FAST_INTERVAL_SECS),
            full_interval: Duration::from_secs(DEFAULT_FULL_INTERVAL_SECS),
            transient_failure_limit: DEFAULT_TRANSIENT_FAILURE_LIMIT,
        }
    }
}

impl BedrockVerificationSettings {
    /// Read verification settings from the process environment and enforce their bounds.
    ///
    /// # Errors
    /// Returns an error when a setting is not an integer or cannot be read from the environment.
    pub fn from_env() -> Result<Self> {
        let fast = environment_value(FAST_INTERVAL_ENV)?;
        let full = environment_value(FULL_INTERVAL_ENV)?;
        let transient_limit = environment_value(TRANSIENT_LIMIT_ENV)?;
        Self::from_values(fast.as_deref(), full.as_deref(), transient_limit.as_deref())
    }

    pub(crate) fn fast_freshness(self) -> Duration {
        self.fast_interval.saturating_mul(3)
    }

    pub(crate) fn full_freshness(self) -> Duration {
        self.full_interval
            .saturating_mul(2)
            .saturating_add(Duration::from_secs(FULL_FRESHNESS_SLACK_SECS))
    }

    pub(crate) fn change_history_window(self) -> Duration {
        MIN_CHANGE_HISTORY_WINDOW.max(
            self.full_freshness()
                .saturating_add(Duration::from_secs(CHANGE_HISTORY_MARGIN_SECS)),
        )
    }

    fn admission_retry_delay(self) -> Duration {
        self.change_history_window().saturating_add(VERIFY_OVERLAP)
    }

    fn from_values(fast: Option<&str>, full: Option<&str>, limit: Option<&str>) -> Result<Self> {
        Ok(Self {
            fast_interval: Duration::from_secs(parse_setting(
                FAST_INTERVAL_ENV,
                fast,
                DEFAULT_FAST_INTERVAL_SECS,
                MIN_FAST_INTERVAL_SECS,
                Some(MAX_FAST_INTERVAL_SECS),
                "an integer number of seconds",
            )?),
            full_interval: Duration::from_secs(parse_setting(
                FULL_INTERVAL_ENV,
                full,
                DEFAULT_FULL_INTERVAL_SECS,
                MIN_FULL_INTERVAL_SECS,
                Some(MAX_FULL_INTERVAL_SECS),
                "an integer number of seconds",
            )?),
            transient_failure_limit: parse_setting(
                TRANSIENT_LIMIT_ENV,
                limit,
                DEFAULT_TRANSIENT_FAILURE_LIMIT,
                MIN_TRANSIENT_FAILURE_LIMIT,
                None,
                "a positive integer",
            )?,
        })
    }
}

const MIN_CHANGE_HISTORY_WINDOW: Duration = Duration::from_secs(MIN_CHANGE_HISTORY_WINDOW_SECS);

fn environment_value(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read {name}")),
    }
}

fn parse_setting<T>(
    name: &str,
    value: Option<&str>,
    default: T,
    floor: T,
    ceiling: Option<T>,
    parse_error: &str,
) -> Result<T>
where
    T: std::str::FromStr + Copy + Ord + std::fmt::Display + tracing::Value,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    let Some(value) = value else {
        return Ok(default);
    };
    let parsed = value
        .parse::<T>()
        .with_context(|| format!("{name} must be {parse_error}"))?;
    if parsed < floor {
        tracing::warn!(
            name,
            configured = parsed,
            floor,
            "Bedrock verification setting is below its floor"
        );
        Ok(floor)
    } else if let Some(ceiling) = ceiling.filter(|ceiling| parsed > *ceiling) {
        anyhow::bail!("{name} must be within the allowed range [{floor}, {ceiling}] seconds")
    } else {
        Ok(parsed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatalVerificationReason {
    AdmissionDefinitive,
    FastDefinitive,
    FullDefinitive,
    SupervisorStopped,
}

impl FatalVerificationReason {
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::AdmissionDefinitive => "Bedrock Runtime region admission failed definitively",
            Self::FastDefinitive => "Bedrock Runtime fast verification failed definitively",
            Self::FullDefinitive => "Bedrock Runtime full verification failed definitively",
            Self::SupervisorStopped => "Bedrock Runtime verification supervisor stopped",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerificationTier {
    Fast,
    Full,
}

impl VerificationTier {
    fn interval(self, settings: BedrockVerificationSettings) -> Duration {
        match self {
            Self::Fast => settings.fast_interval,
            Self::Full => settings.full_interval,
        }
    }

    fn freshness(self, settings: BedrockVerificationSettings) -> Duration {
        match self {
            Self::Fast => settings.fast_freshness(),
            Self::Full => settings.full_freshness(),
        }
    }

    const fn definitive_reason(self) -> FatalVerificationReason {
        match self {
            Self::Fast => FatalVerificationReason::FastDefinitive,
            Self::Full => FatalVerificationReason::FullDefinitive,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Full => "full",
        }
    }
}

#[derive(Default)]
struct FailureCounters {
    fast: AtomicU32,
    full: AtomicU32,
}

impl FailureCounters {
    fn increment(&self, tier: VerificationTier) -> u32 {
        let counter = match tier {
            VerificationTier::Fast => &self.fast,
            VerificationTier::Full => &self.full,
        };
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(1);
            match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }

    fn record_success(&self, tier: VerificationTier) {
        match tier {
            VerificationTier::Fast => self.fast.store(0, Ordering::Relaxed),
            VerificationTier::Full => {
                self.fast.store(0, Ordering::Relaxed);
                self.full.store(0, Ordering::Relaxed);
            }
        }
    }

    #[cfg(test)]
    fn values(&self) -> (u32, u32) {
        (
            self.fast.load(Ordering::Relaxed),
            self.full.load(Ordering::Relaxed),
        )
    }
}

enum CheckOutcome<Evidence> {
    Result(anyhow::Result<Evidence>),
    Stale,
}

enum PollWait {
    Update(bool),
    Tick,
    Stale,
}

#[expect(
    clippy::too_many_arguments,
    reason = "each tier owns independent verification, freshness, observation, and fatal callbacks"
)]
#[expect(
    clippy::too_many_lines,
    reason = "the tier loop coordinates evidence, definitive findings, transient retries, and scheduled admission retries"
)]
async fn run_verification_tier_with<Evidence, F, Fut, S, SFut, R, RFut, T, TFut>(
    tier: VerificationTier,
    region: String,
    settings: BedrockVerificationSettings,
    counters: Arc<FailureCounters>,
    fast_observation_tx: watch::Sender<Option<Instant>>,
    mut fast_observation_rx: watch::Receiver<Option<Instant>>,
    refresh: Option<Arc<Notify>>,
    mut verify: F,
    mut on_success: S,
    mut send_fatal: R,
    mut on_transient: T,
) -> FatalVerificationReason
where
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = anyhow::Result<Evidence>> + Send,
    Evidence: Send,
    S: FnMut(Instant, Evidence) -> SFut + Send,
    SFut: Future<Output = ()> + Send,
    R: FnMut(FatalVerificationReason) -> RFut + Send,
    RFut: Future<Output = bool> + Send,
    T: FnMut() -> TFut + Send,
    TFut: Future<Output = ()> + Send,
{
    let freshness = tier.freshness(settings);
    let interval_duration = tier.interval(settings);
    let mut interval = None;
    let mut last_success = None;
    let mut retry_after = None;
    let mut updates_open = tier == VerificationTier::Fast;

    loop {
        if wait_for_attempt(
            tier,
            settings,
            freshness,
            &counters,
            &mut fast_observation_rx,
            &mut updates_open,
            &mut interval,
            &mut last_success,
            &mut retry_after,
            refresh.clone(),
        )
        .await
        .is_err()
        {
            // Evidence expired between checks: the gate already refuses the
            // region; close it explicitly and check again now.
            tracing::warn!(
                region,
                tier = tier.label(),
                "Bedrock Runtime verification evidence is stale"
            );
            on_transient().await;
            last_success = None;
            interval = None;
            continue;
        }

        let started_at = Instant::now();
        let verification = verify();
        tokio::pin!(verification);
        let outcome = check_until_deadline(
            tier,
            settings,
            freshness,
            &counters,
            &mut fast_observation_rx,
            &mut updates_open,
            &mut interval,
            &mut last_success,
            &mut retry_after,
            verification.as_mut(),
        )
        .await;
        match outcome {
            CheckOutcome::Stale => {
                // A check outlived the evidence it would have renewed. The
                // region stays closed while it is retried.
                on_transient().await;
                let failures = counters.increment(tier);
                tracing::warn!(
                    region,
                    tier = tier.label(),
                    failures,
                    "Bedrock Runtime verification check did not finish before its evidence expired"
                );
                last_success = None;
                retry_after = Some(retry_backoff(failures));
            }
            CheckOutcome::Result(Ok(evidence)) => {
                on_success(started_at, evidence).await;
                publish_fast_observation(&fast_observation_tx, started_at);
                counters.record_success(tier);
                last_success = Some(started_at);
                retry_after = None;
                interval = Some(poll_interval(
                    started_at + interval_duration,
                    interval_duration,
                ));
            }
            CheckOutcome::Result(Err(err)) => {
                if classify_verification_error(&err) == VerificationFailureKind::Definitive {
                    let reason = tier.definitive_reason();
                    tracing::error!(
                        region,
                        tier = tier.label(),
                        error = %format!("{err:#}"),
                        "Bedrock Runtime verification failed definitively"
                    );
                    if !send_fatal(reason).await {
                        let delay = settings.admission_retry_delay();
                        tracing::warn!(
                            region,
                            tier = tier.label(),
                            retry_after_secs = delay.as_secs(),
                            "Bedrock Runtime region retry scheduled after the CloudTrail history window"
                        );
                        last_success = None;
                        interval = None;
                        // Neither a full-sweep request nor expiry of an observation
                        // from the other tier can shorten the history window.
                        time::sleep(delay).await;
                        fast_observation_rx.mark_unchanged();
                        if let Some(refresh) = &refresh {
                            // The upcoming sweep already reads the latest inputs.
                            let _ = futures_util::FutureExt::now_or_never(refresh.notified());
                        }
                        continue;
                    }
                    return reason;
                }
                on_transient().await;
                let failures = counters.increment(tier);
                log_transient_failure(region.as_str(), tier, failures, settings, &err);
                retry_after = Some(retry_backoff(failures));
            }
        }
    }
}

fn poll_interval(start: Instant, duration: Duration) -> Interval {
    let mut interval = time::interval_at(start, duration);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}

fn publish_fast_observation(sender: &watch::Sender<Option<Instant>>, observation: Instant) {
    sender.send_modify(|current| {
        if current.is_none_or(|previous| observation > previous) {
            *current = Some(observation);
        }
    });
}

fn retry_backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(5);
    let seconds = 1_u64
        .checked_shl(shift)
        .unwrap_or(MAX_RETRY_DELAY_SECS)
        .min(MAX_RETRY_DELAY_SECS);
    Duration::from_secs(seconds)
}

fn log_transient_failure(
    region: &str,
    tier: VerificationTier,
    failures: u32,
    settings: BedrockVerificationSettings,
    err: &anyhow::Error,
) {
    if failures >= settings.transient_failure_limit {
        tracing::warn!(
            region,
            tier = tier.label(),
            error = %format!("{err:#}"),
            failures,
            warning_threshold = settings.transient_failure_limit,
            "Bedrock Runtime verification reached its transient warning threshold"
        );
    } else {
        tracing::warn!(
            region,
            tier = tier.label(),
            error = %format!("{err:#}"),
            failures,
            "Bedrock Runtime verification encountered a transient failure"
        );
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the scheduler carries per-tier freshness, retry, counter, and observation state"
)]
async fn wait_for_attempt(
    tier: VerificationTier,
    settings: BedrockVerificationSettings,
    freshness: Duration,
    counters: &FailureCounters,
    updates: &mut watch::Receiver<Option<Instant>>,
    updates_open: &mut bool,
    interval: &mut Option<Interval>,
    last_success: &mut Option<Instant>,
    retry_after: &mut Option<Duration>,
    refresh: Option<Arc<Notify>>,
) -> Result<()> {
    // A full sweep can renew fast evidence while a retry waits, but reopening
    // still needs the fast tier's own pass. Keep its original retry deadline.
    let retry_at = retry_after.take().map(|delay| Instant::now() + delay);
    loop {
        consume_pending_update(
            tier,
            settings,
            counters,
            updates,
            updates_open,
            interval,
            last_success,
            retry_after,
        );
        let deadline = last_success.map(|at| at + freshness);
        if deadline.is_some_and(|at| Instant::now() >= at) {
            anyhow::bail!("verification evidence is stale");
        }
        if let Some(wake_at) = retry_at {
            if wait_for_time(
                wake_at,
                deadline,
                tier,
                settings,
                counters,
                updates,
                updates_open,
                interval,
                last_success,
                retry_after,
                refresh.clone(),
            )
            .await
            {
                return Ok(());
            }
        } else if let Some(poll_interval) = interval.as_mut() {
            let decision = {
                let tick = poll_interval.tick();
                tokio::pin!(tick);
                tokio::select! {
                    biased;
                    changed = updates.changed(), if *updates_open => {
                        PollWait::Update(changed.is_ok())
                    }
                    () = time::sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {
                        PollWait::Stale
                    }
                    _ = &mut tick => PollWait::Tick,
                    () = wait_for_refresh(refresh.clone()), if refresh.is_some() => PollWait::Tick,
                }
            };
            match decision {
                PollWait::Update(open) => {
                    *updates_open = open;
                    if open {
                        apply_current_update(
                            tier,
                            settings,
                            counters,
                            updates,
                            interval,
                            last_success,
                            retry_after,
                        );
                    }
                }
                PollWait::Tick => return Ok(()),
                PollWait::Stale => anyhow::bail!("verification evidence is stale"),
            }
        } else {
            return Ok(());
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the retry wait must update the shared fast observation state atomically"
)]
async fn wait_for_time(
    wake_at: Instant,
    deadline: Option<Instant>,
    tier: VerificationTier,
    settings: BedrockVerificationSettings,
    counters: &FailureCounters,
    updates: &mut watch::Receiver<Option<Instant>>,
    updates_open: &mut bool,
    interval: &mut Option<Interval>,
    last_success: &mut Option<Instant>,
    retry_after: &mut Option<Duration>,
    refresh: Option<Arc<Notify>>,
) -> bool {
    tokio::select! {
        biased;
        changed = updates.changed(), if *updates_open => {
            *updates_open = changed.is_ok();
            if *updates_open {
                apply_current_update(
                    tier,
                    settings,
                    counters,
                    updates,
                    interval,
                    last_success,
                    retry_after,
                );
            }
            false
        }
        () = time::sleep_until(deadline.unwrap_or(wake_at)), if deadline.is_some() => false,
        () = time::sleep_until(wake_at) => true,
        () = wait_for_refresh(refresh), if refresh.is_some() => true,
    }
}

async fn wait_for_refresh(refresh: Option<Arc<Notify>>) {
    match refresh {
        Some(refresh) => refresh.notified().await,
        None => std::future::pending().await,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the fast evidence observation updates scheduler state while a retry waits"
)]
fn consume_pending_update(
    tier: VerificationTier,
    settings: BedrockVerificationSettings,
    counters: &FailureCounters,
    updates: &mut watch::Receiver<Option<Instant>>,
    updates_open: &mut bool,
    interval: &mut Option<Interval>,
    last_success: &mut Option<Instant>,
    retry_after: &mut Option<Duration>,
) {
    if !*updates_open {
        return;
    }
    match updates.has_changed() {
        Ok(true) => {
            apply_current_update(
                tier,
                settings,
                counters,
                updates,
                interval,
                last_success,
                retry_after,
            );
        }
        Ok(false) => {}
        Err(_) => *updates_open = false,
    }
}

fn apply_current_update(
    tier: VerificationTier,
    settings: BedrockVerificationSettings,
    counters: &FailureCounters,
    updates: &mut watch::Receiver<Option<Instant>>,
    interval: &mut Option<Interval>,
    last_success: &mut Option<Instant>,
    retry_after: &mut Option<Duration>,
) {
    let observation = *updates.borrow_and_update();
    if tier == VerificationTier::Fast {
        adopt_fast_observation(
            observation,
            settings,
            counters,
            interval,
            last_success,
            retry_after,
        );
    }
}

fn adopt_fast_observation(
    observation: Option<Instant>,
    settings: BedrockVerificationSettings,
    counters: &FailureCounters,
    interval: &mut Option<Interval>,
    last_success: &mut Option<Instant>,
    retry_after: &mut Option<Duration>,
) {
    let Some(observation) =
        observation.filter(|at| last_success.is_none_or(|previous| *at > previous))
    else {
        return;
    };
    *last_success = Some(observation);
    counters.record_success(VerificationTier::Fast);
    *retry_after = None;
    *interval = Some(poll_interval(
        observation + settings.fast_interval,
        settings.fast_interval,
    ));
}

#[expect(
    clippy::too_many_arguments,
    reason = "the verifier deadline and shared fast evidence must be checked together"
)]
async fn check_until_deadline<Evidence, Fut>(
    tier: VerificationTier,
    settings: BedrockVerificationSettings,
    freshness: Duration,
    counters: &FailureCounters,
    updates: &mut watch::Receiver<Option<Instant>>,
    updates_open: &mut bool,
    interval: &mut Option<Interval>,
    last_success: &mut Option<Instant>,
    retry_after: &mut Option<Duration>,
    verification: std::pin::Pin<&mut Fut>,
) -> CheckOutcome<Evidence>
where
    Fut: Future<Output = anyhow::Result<Evidence>>,
{
    let mut verification = verification;
    loop {
        consume_pending_update(
            tier,
            settings,
            counters,
            updates,
            updates_open,
            interval,
            last_success,
            retry_after,
        );
        let deadline = last_success.map(|at| at + freshness);
        if deadline.is_some_and(|at| Instant::now() >= at) {
            return CheckOutcome::Stale;
        }
        if let Some(deadline) = deadline {
            tokio::select! {
                biased;
                changed = updates.changed(), if tier == VerificationTier::Fast && *updates_open => {
                    *updates_open = changed.is_ok();
                    if *updates_open {
                        apply_current_update(
                            tier,
                            settings,
                            counters,
                            updates,
                            interval,
                            last_success,
                            retry_after,
                        );
                    }
                }
                () = time::sleep_until(deadline) => return CheckOutcome::Stale,
                result = time::timeout_at(deadline, verification.as_mut()) => {
                    return match result {
                        Ok(result) => CheckOutcome::Result(result),
                        Err(_) => CheckOutcome::Stale,
                    };
                }
            }
        } else {
            tokio::select! {
                biased;
                changed = updates.changed(), if tier == VerificationTier::Fast && *updates_open => {
                    *updates_open = changed.is_ok();
                    if *updates_open {
                        apply_current_update(
                            tier,
                            settings,
                            counters,
                            updates,
                            interval,
                            last_success,
                            retry_after,
                        );
                    }
                }
                result = verification.as_mut() => return CheckOutcome::Result(result),
            }
        }
    }
}

/// Run the snapshot-driven regional verifier until the binding watch closes.
pub async fn run_periodic_verification(
    state: BedrockRuntimeState,
    verifier: Arc<BedrockVerifier>,
    settings: BedrockVerificationSettings,
    fatal_tx: mpsc::UnboundedSender<FatalVerificationReason>,
) {
    state.configure_verification_settings(settings).await;
    let mut updates = state.subscribe_to_binding_snapshots().await;
    let history_lock = Arc::new(Mutex::new(()));
    let mut active_tasks = BTreeMap::<String, ActiveRegionTask>::new();
    loop {
        let inputs = state.verification_inputs().await;
        let changes =
            reconcile_region_task_handles(&mut active_tasks, inputs, |region, _, refresh| {
                let state = state.clone();
                let verifier = Arc::clone(&verifier);
                let history_lock = Arc::clone(&history_lock);
                let fatal_tx = fatal_tx.clone();
                tokio::spawn(async move {
                    run_region_verification(
                        state,
                        verifier,
                        region,
                        settings,
                        history_lock,
                        refresh,
                        fatal_tx,
                    )
                    .await;
                })
            });
        state
            .reconcile_verification_regions(&changes.current_regions)
            .await;
        if updates.changed().await.is_err() {
            return;
        }
    }
}

struct RegionTaskChanges {
    current_regions: Vec<String>,
}

struct ActiveRegionTask {
    inputs: RegionVerificationInputs,
    full_refresh: Arc<Notify>,
    task: JoinHandle<()>,
}

fn reconcile_region_task_handles<F>(
    active: &mut BTreeMap<String, ActiveRegionTask>,
    desired: BTreeMap<String, RegionVerificationInputs>,
    mut start: F,
) -> RegionTaskChanges
where
    F: FnMut(String, RegionVerificationInputs, Arc<Notify>) -> JoinHandle<()>,
{
    let current_regions = desired.keys().cloned().collect::<Vec<_>>();
    let removed = active
        .keys()
        .filter(|region| !desired.contains_key(*region))
        .cloned()
        .collect::<Vec<_>>();
    for region in removed {
        if let Some(task) = active.remove(&region) {
            task.task.abort();
        }
    }
    for (region, inputs) in desired {
        if let Some(task) = active.get_mut(&region) {
            if task.inputs != inputs {
                task.inputs = inputs;
                task.full_refresh.notify_one();
            }
        } else {
            let full_refresh = Arc::new(Notify::new());
            let handle = start(region.clone(), inputs.clone(), Arc::clone(&full_refresh));
            active.insert(
                region,
                ActiveRegionTask {
                    inputs,
                    full_refresh,
                    task: handle,
                },
            );
        }
    }
    RegionTaskChanges { current_regions }
}

#[expect(
    clippy::too_many_lines,
    reason = "the region task composes both verification tiers and their shared state"
)]
async fn run_region_verification(
    state: BedrockRuntimeState,
    verifier: Arc<BedrockVerifier>,
    region: String,
    settings: BedrockVerificationSettings,
    history_lock: Arc<Mutex<()>>,
    full_refresh: Arc<Notify>,
    fatal_tx: mpsc::UnboundedSender<FatalVerificationReason>,
) {
    let credentials = state.verification_credentials();
    let counters = Arc::new(FailureCounters::default());
    let (fast_observation_tx, fast_observation_rx) = watch::channel(None);

    let fast_suspend = suspend_on_transient(
        &state,
        &region,
        sweep_requested_by(VerificationTier::Fast, &full_refresh),
    )
    .await;
    let full_suspend = suspend_on_transient(
        &state,
        &region,
        sweep_requested_by(VerificationTier::Full, &full_refresh),
    )
    .await;

    let fast_state = state.clone();
    let fast_check_state = fast_state.clone();
    let fast_region = region.clone();
    let fast_verifier = Arc::clone(&verifier);
    let fast_credentials = Arc::clone(&credentials);
    let fast_incomplete = Arc::clone(&fast_suspend);
    let fast_check = move || {
        let verifier = Arc::clone(&fast_verifier);
        let credentials = Arc::clone(&fast_credentials);
        let state = fast_check_state.clone();
        let region = fast_region.clone();
        let on_incomplete = Arc::clone(&fast_incomplete);
        async move {
            let inputs = state
                .verification_input_for_region(&region)
                .await
                .unwrap_or_default();
            let retention_modes = inputs
                .retention_modes
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            verifier
                .verify_capture_settings_with_retention_modes(
                    &credentials,
                    &region,
                    &retention_modes,
                    &*on_incomplete,
                )
                .await
        }
    };
    let fast_mark_state = fast_state.clone();
    let fast_mark_region = region.clone();
    let fast_mark = move |at| {
        let state = fast_mark_state.clone();
        let region = fast_mark_region.clone();
        async move { state.mark_fast_verified(&region, at).await }
    };
    let fast_report_state = state.clone();
    let fast_report_region = region.clone();
    let fast_report_tx = fatal_tx.clone();
    let fast_report = move |reason| {
        let state = fast_report_state.clone();
        let region = fast_report_region.clone();
        let fatal_tx = fast_report_tx.clone();
        async move { send_fatal_if_region_is_served(&state, &region, &fatal_tx, reason).await }
    };

    let full_state = state.clone();
    let full_region = region.clone();
    let full_verifier = Arc::clone(&verifier);
    let full_credentials = Arc::clone(&credentials);
    let full_history_lock = Arc::clone(&history_lock);
    let full_incomplete = Arc::clone(&full_suspend);
    let full_check = move || {
        let state = full_state.clone();
        let verifier = Arc::clone(&full_verifier);
        let credentials = Arc::clone(&full_credentials);
        let history_lock = Arc::clone(&full_history_lock);
        let region = full_region.clone();
        let on_incomplete = Arc::clone(&full_incomplete);
        async move {
            verify_full_region(
                &state,
                &verifier,
                &credentials,
                &region,
                settings,
                &history_lock,
                &*on_incomplete,
            )
            .await
        }
    };
    let full_mark_state = state.clone();
    let full_mark_region = region.clone();
    let refresh_after_success = Arc::clone(&full_refresh);
    let full_mark = move |at, selectors: Vec<String>| {
        let state = full_mark_state.clone();
        let region = full_mark_region.clone();
        let refresh = Arc::clone(&refresh_after_success);
        async move {
            state
                .mark_full_verified(&region, at, &selectors, &refresh)
                .await;
        }
    };
    let full_report_state = state.clone();
    let full_report_region = region.clone();
    let full_report_tx = fatal_tx;
    let full_report = move |reason| {
        let state = full_report_state.clone();
        let region = full_report_region.clone();
        let fatal_tx = full_report_tx.clone();
        async move { send_fatal_if_region_is_served(&state, &region, &fatal_tx, reason).await }
    };

    let fast_loop = run_verification_tier_with(
        VerificationTier::Fast,
        region.clone(),
        settings,
        Arc::clone(&counters),
        fast_observation_tx.clone(),
        fast_observation_rx,
        None,
        fast_check,
        move |at, ()| fast_mark(at),
        fast_report,
        move || {
            fast_suspend();
            std::future::ready(())
        },
    );
    let full_loop = run_verification_tier_with(
        VerificationTier::Full,
        region.clone(),
        settings,
        counters,
        fast_observation_tx,
        watch::channel(None).1,
        Some(full_refresh),
        full_check,
        full_mark,
        full_report,
        move || {
            full_suspend();
            std::future::ready(())
        },
    );
    tokio::pin!(fast_loop, full_loop);
    tokio::select! {
        _ = &mut fast_loop => {}
        _ = &mut full_loop => {}
    }
}

/// The hook each tier calls on a transient error: close the region until
/// both tiers pass again, and ask the full sweep to run now so the region is
/// not held for the sweep's whole interval.
/// The fast tier asks for a full sweep when it closes the region. The full
/// tier does not wake itself: a stored wake-up would cut short its own retry
/// backoff and turn a persistent failure into back-to-back sweeps.
fn sweep_requested_by(tier: VerificationTier, full_refresh: &Arc<Notify>) -> Option<&Arc<Notify>> {
    match tier {
        VerificationTier::Fast => Some(full_refresh),
        VerificationTier::Full => None,
    }
}

pub(crate) async fn suspend_on_transient(
    state: &BedrockRuntimeState,
    region: &str,
    full_refresh: Option<&Arc<Notify>>,
) -> Arc<OnIncomplete<'static>> {
    let suspension = state.region_suspension(region).await;
    let full_refresh = full_refresh.map(Arc::clone);
    Arc::new(move || {
        suspension.record(Instant::now());
        if let Some(full_refresh) = &full_refresh {
            full_refresh.notify_one();
        }
    })
}

async fn send_fatal_if_region_is_served(
    state: &BedrockRuntimeState,
    region: &str,
    fatal_tx: &mpsc::UnboundedSender<FatalVerificationReason>,
    reason: FatalVerificationReason,
) -> bool {
    let mut was_admitted = false;
    state
        .report_fatal_if_region_is_served(region, |admitted| {
            was_admitted = admitted;
            let _ = fatal_tx.send(served_reason(admitted, reason));
        })
        .await;
    was_admitted
}

/// A region that never passed both tiers has served nothing, so any failure
/// there refuses only that region.
const fn served_reason(admitted: bool, reason: FatalVerificationReason) -> FatalVerificationReason {
    if admitted {
        reason
    } else {
        FatalVerificationReason::AdmissionDefinitive
    }
}

async fn verify_full_region(
    state: &BedrockRuntimeState,
    verifier: &BedrockVerifier,
    credentials: &BedrockCredentials,
    region: &str,
    settings: BedrockVerificationSettings,
    history_lock: &Arc<Mutex<()>>,
    on_incomplete: &OnIncomplete<'_>,
) -> anyhow::Result<Vec<String>> {
    let inputs = state
        .verification_input_for_region(region)
        .await
        .unwrap_or_default();
    let retention_modes = inputs
        .retention_modes
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    verify_full_sweep_with(
        std::future::ready(inputs.selectors),
        Arc::clone(history_lock),
        |selectors| {
            let retention_modes = &retention_modes;
            async move {
                verifier
                    .verify_region_with_retention_modes(
                        credentials,
                        region,
                        &selectors,
                        retention_modes,
                        on_incomplete,
                    )
                    .await
            }
        },
        || {
            let retention_modes = &retention_modes;
            async move {
                let anchor = SystemTime::now()
                    .checked_sub(settings.change_history_window())
                    .unwrap_or(UNIX_EPOCH);
                verifier
                    .verify_since_with_retention_modes(
                        credentials,
                        region,
                        anchor,
                        retention_modes,
                        on_incomplete,
                    )
                    .await
                    .map(|_| ())
            }
        },
    )
    .await
}

async fn verify_history_serialized<F, Fut>(
    history_lock: &Mutex<()>,
    verify_history: F,
) -> anyhow::Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let _guard = history_lock.lock().await;
    verify_history().await
}

async fn verify_full_sweep_with<
    SelectorFuture,
    RegionCheck,
    RegionFuture,
    HistoryCheck,
    HistoryFuture,
>(
    selectors: SelectorFuture,
    history_lock: Arc<Mutex<()>>,
    verify_region: RegionCheck,
    verify_history: HistoryCheck,
) -> anyhow::Result<Vec<String>>
where
    SelectorFuture: Future<Output = Vec<String>>,
    RegionCheck: FnOnce(Vec<String>) -> RegionFuture,
    RegionFuture: Future<Output = anyhow::Result<()>>,
    HistoryCheck: FnOnce() -> HistoryFuture,
    HistoryFuture: Future<Output = anyhow::Result<()>>,
{
    let selectors = selectors.await;
    let verified_selectors = selectors.clone();
    verify_region(selectors).await?;
    verify_history_serialized(&history_lock, verify_history).await?;
    Ok(verified_selectors)
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "scripted verifier tests use assertions to expose failed assumptions"
)]
mod tests {
    use std::{
        collections::VecDeque,
        future::Future,
        pin::Pin,
        sync::{Arc, Mutex},
    };

    use super::*;

    #[test]
    fn failures_before_admission_refuse_only_their_region() {
        for reason in [
            FatalVerificationReason::FastDefinitive,
            FatalVerificationReason::FullDefinitive,
        ] {
            assert_eq!(
                served_reason(false, reason),
                FatalVerificationReason::AdmissionDefinitive
            );
            assert_eq!(served_reason(true, reason), reason);
        }
    }

    fn short_settings() -> BedrockVerificationSettings {
        BedrockVerificationSettings {
            fast_interval: Duration::from_secs(5),
            full_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        }
    }

    fn region_inputs(selectors: &[&str], retention_modes: &[&str]) -> RegionVerificationInputs {
        RegionVerificationInputs {
            selectors: selectors.iter().map(|value| (*value).to_owned()).collect(),
            retention_modes: retention_modes
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
        }
    }

    fn finding() -> std::result::Result<(), VerificationError> {
        Err(VerificationError::Findings("scripted finding".to_owned()))
    }

    fn incomplete() -> std::result::Result<(), VerificationError> {
        Err(VerificationError::Incomplete(
            "scripted transient".to_owned(),
        ))
    }

    fn scripted_check(
        results: Vec<std::result::Result<(), VerificationError>>,
    ) -> impl FnMut() -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>> + Send {
        let results = Arc::new(Mutex::new(VecDeque::from(results)));
        move || {
            let result = results.lock().expect("script lock").pop_front();
            let future: Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>> = match result {
                Some(result) => Box::pin(async move { result.map_err(anyhow::Error::from) }),
                None => Box::pin(std::future::pending()),
            };
            future
        }
    }

    fn start_tier(
        tier: VerificationTier,
        settings: BedrockVerificationSettings,
        results: Vec<std::result::Result<(), VerificationError>>,
    ) -> (
        JoinHandle<FatalVerificationReason>,
        Arc<FailureCounters>,
        mpsc::UnboundedReceiver<FatalVerificationReason>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let suspensions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&suspensions);
        let counters = Arc::new(FailureCounters::default());
        let (fast_observation_tx, fast_observation_rx) = watch::channel(None);
        let (fatal_tx, fatal_rx) = mpsc::unbounded_channel();
        let send_fatal = move |reason| {
            let _ = fatal_tx.send(reason);
            async { true }
        };
        let task = tokio::spawn(run_verification_tier_with(
            tier,
            "us-east-1".to_owned(),
            settings,
            Arc::clone(&counters),
            fast_observation_tx,
            fast_observation_rx,
            None,
            scripted_check(results),
            |_, ()| async {},
            send_fatal,
            move || {
                counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                async {}
            },
        ));
        (task, counters, fatal_rx, suspensions)
    }

    async fn advance(duration: Duration) {
        time::advance(duration).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }

    #[test]
    fn settings_use_defaults_and_derived_freshness_bounds() {
        let settings = BedrockVerificationSettings::from_values(None, None, None)
            .expect("default settings parse");
        assert_eq!(settings, BedrockVerificationSettings::default());
        assert_eq!(settings.fast_freshness(), Duration::from_secs(45));
        assert_eq!(settings.full_freshness(), Duration::from_secs(540));
        assert_eq!(settings.change_history_window(), Duration::from_secs(3600));
        assert_eq!(settings.admission_retry_delay(), Duration::from_mins(75));

        let maximums = BedrockVerificationSettings::from_values(Some("15"), Some("240"), None)
            .expect("maximum intervals parse");
        assert_eq!(maximums.fast_freshness(), Duration::from_secs(45));
        assert_eq!(maximums.full_freshness(), Duration::from_secs(540));
        assert_eq!(maximums.change_history_window(), Duration::from_secs(3600));
    }

    #[test]
    fn settings_apply_floors_and_reject_invalid_values() {
        let floored = BedrockVerificationSettings::from_values(Some("1"), Some("1"), Some("0"))
            .expect("values below the floors are clamped");
        assert_eq!(floored.fast_interval, Duration::from_secs(5));
        assert_eq!(floored.full_interval, Duration::from_secs(60));
        assert_eq!(floored.transient_failure_limit, 1);
        assert!(BedrockVerificationSettings::from_values(Some("bad"), None, None).is_err());
        assert!(BedrockVerificationSettings::from_values(None, Some("-1"), None).is_err());
        assert!(BedrockVerificationSettings::from_values(None, None, Some("bad")).is_err());

        let fast_error = BedrockVerificationSettings::from_values(Some("16"), None, None)
            .expect_err("fast interval above its ceiling is rejected")
            .to_string();
        assert!(fast_error.contains(FAST_INTERVAL_ENV));
        assert!(fast_error.contains("[5, 15]"));
        let full_error = BedrockVerificationSettings::from_values(None, Some("241"), None)
            .expect_err("full interval above its ceiling is rejected")
            .to_string();
        assert!(full_error.contains(FULL_INTERVAL_ENV));
        assert!(full_error.contains("[60, 240]"));
    }

    #[tokio::test(start_paused = true)]
    async fn pre_admission_definitive_failure_retries_after_the_history_lookback() {
        assert_admission_delay(VerificationTier::Fast).await;
    }

    #[tokio::test(start_paused = true)]
    async fn pre_admission_full_retry_ignores_sweep_requests_during_lookback() {
        assert_admission_delay(VerificationTier::Full).await;
    }

    async fn assert_admission_delay(tier: VerificationTier) {
        let settings = short_settings();
        let refresh = Arc::new(Notify::new());
        let (observations_tx, observations_rx) = watch::channel(None);
        let (success_tx, mut successes) = mpsc::unbounded_channel();
        let (fatal_tx, mut fatal_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_verification_tier_with(
            tier,
            "us-east-1".to_owned(),
            settings,
            Arc::new(FailureCounters::default()),
            observations_tx.clone(),
            observations_rx,
            (tier == VerificationTier::Full).then(|| Arc::clone(&refresh)),
            scripted_check(vec![finding(), Ok(())]),
            move |at, ()| {
                let _ = success_tx.send(at);
                async {}
            },
            move |reason| {
                let _ = fatal_tx.send(reason);
                async { false }
            },
            || async {},
        ));
        tokio::task::yield_now().await;
        assert_eq!(successes.try_recv(), Err(mpsc::error::TryRecvError::Empty));
        assert_eq!(fatal_rx.try_recv(), Ok(tier.definitive_reason()));
        let delay = settings.admission_retry_delay();
        // The other tier can still publish an observation or request a sweep.
        publish_fast_observation(&observations_tx, Instant::now());
        refresh.notify_one();
        advance(Duration::ZERO).await;
        advance(delay.saturating_sub(Duration::from_secs(1))).await;
        assert_eq!(successes.try_recv(), Err(mpsc::error::TryRecvError::Empty));
        assert!(!task.is_finished());
        advance(Duration::from_secs(1)).await;
        assert!(successes.try_recv().is_ok());
        assert!(!task.is_finished());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn definitive_fast_failure_after_admission_is_sent_as_fatal() {
        let (task, _, mut fatal_rx, _) = start_tier(
            VerificationTier::Fast,
            short_settings(),
            vec![Ok(()), finding()],
        );
        tokio::task::yield_now().await;
        advance(Duration::from_secs(5)).await;
        assert_eq!(
            fatal_rx.recv().await,
            Some(FatalVerificationReason::FastDefinitive)
        );
        assert_eq!(
            task.await.expect("fast task"),
            FatalVerificationReason::FastDefinitive
        );
    }

    #[tokio::test(start_paused = true)]
    async fn definitive_full_failure_after_admission_is_sent_as_fatal() {
        let (task, _, mut fatal_rx, _) = start_tier(
            VerificationTier::Full,
            short_settings(),
            vec![Ok(()), finding()],
        );
        tokio::task::yield_now().await;
        advance(Duration::from_secs(60)).await;
        assert_eq!(
            fatal_rx.recv().await,
            Some(FatalVerificationReason::FullDefinitive)
        );
        assert_eq!(
            task.await.expect("full task"),
            FatalVerificationReason::FullDefinitive
        );
    }

    #[tokio::test(start_paused = true)]
    async fn definitive_cloudtrail_history_failure_is_fatal_in_full_tier() {
        let calls = Arc::new(AtomicU32::new(0));
        let call_count = Arc::clone(&calls);
        let verify = move || {
            let ordinal = call_count.fetch_add(1, Ordering::Relaxed);
            async move {
                verify_full_sweep_with(
                    std::future::ready(Vec::new()),
                    Arc::new(tokio::sync::Mutex::new(())),
                    |_| async { Ok(()) },
                    || async move {
                        if ordinal == 0 {
                            Ok(())
                        } else {
                            Err(VerificationError::Findings("history finding".to_owned()).into())
                        }
                    },
                )
                .await
            }
        };
        let counters = Arc::new(FailureCounters::default());
        let (observations_tx, observations_rx) = watch::channel(None);
        let (fatal_tx, mut fatal_rx) = mpsc::unbounded_channel();
        let send_fatal = move |reason| {
            let _ = fatal_tx.send(reason);
            async { true }
        };
        let task = tokio::spawn(run_verification_tier_with(
            VerificationTier::Full,
            "us-east-1".to_owned(),
            short_settings(),
            counters,
            observations_tx,
            observations_rx,
            None,
            verify,
            |_, _selectors| async {},
            send_fatal,
            || async {},
        ));
        tokio::task::yield_now().await;
        advance(Duration::from_secs(60)).await;
        assert_eq!(
            fatal_rx.recv().await,
            Some(FatalVerificationReason::FullDefinitive)
        );
        assert_eq!(
            task.await.expect("history task"),
            FatalVerificationReason::FullDefinitive
        );
    }

    #[tokio::test]
    async fn history_calls_for_different_regions_do_not_overlap() {
        let history_lock = Arc::new(tokio::sync::Mutex::new(()));
        let active = Arc::new(AtomicU32::new(0));
        let maximum = Arc::new(AtomicU32::new(0));

        let first_lock = Arc::clone(&history_lock);
        let first_active = Arc::clone(&active);
        let first_maximum = Arc::clone(&maximum);
        let first = tokio::spawn(async move {
            verify_full_sweep_with(
                std::future::ready(Vec::new()),
                Arc::clone(&first_lock),
                |_| async { Ok(()) },
                || async move {
                    let count = first_active.fetch_add(1, Ordering::Relaxed) + 1;
                    first_maximum.fetch_max(count, Ordering::Relaxed);
                    tokio::task::yield_now().await;
                    first_active.fetch_sub(1, Ordering::Relaxed);
                    Ok(())
                },
            )
            .await
        });

        let second_lock = Arc::clone(&history_lock);
        let second_active = Arc::clone(&active);
        let second_maximum = Arc::clone(&maximum);
        let second = tokio::spawn(async move {
            verify_full_sweep_with(
                std::future::ready(Vec::new()),
                Arc::clone(&second_lock),
                |_| async { Ok(()) },
                || async move {
                    let count = second_active.fetch_add(1, Ordering::Relaxed) + 1;
                    second_maximum.fetch_max(count, Ordering::Relaxed);
                    tokio::task::yield_now().await;
                    second_active.fetch_sub(1, Ordering::Relaxed);
                    Ok(())
                },
            )
            .await
        });

        first
            .await
            .expect("first region verification")
            .expect("first history");
        second
            .await
            .expect("second region verification")
            .expect("second history");
        assert_eq!(maximum.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn full_sweep_publishes_only_selectors_captured_when_it_started() {
        let selectors_at_start = vec!["selector-old".to_owned()];
        let current_selectors = Arc::new(tokio::sync::Mutex::new(selectors_at_start.clone()));
        let selector_source_state = Arc::clone(&current_selectors);
        let selector_source = async move { selector_source_state.lock().await.clone() };
        let history_lock = Arc::new(tokio::sync::Mutex::new(()));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        let sweep = tokio::spawn(verify_full_sweep_with(
            selector_source,
            history_lock,
            move |selectors| async move {
                assert_eq!(selectors, vec!["selector-old"]);
                let _ = started_tx.send(());
                resume_rx.await.map_err(anyhow::Error::msg)?;
                Ok(())
            },
            || async { Ok(()) },
        ));

        started_rx.await.expect("region check started");
        *current_selectors.lock().await =
            vec!["selector-old".to_owned(), "selector-new".to_owned()];
        resume_tx.send(()).expect("resume region check");
        let verified_selectors = sweep
            .await
            .expect("full sweep task")
            .expect("full sweep succeeded");
        assert_eq!(verified_selectors, vec!["selector-old"]);

        let mut gate = crate::bedrock_runtime::VerificationGate::default();
        let verified_at = Instant::now();
        gate.mark_fast_verified("us-east-1", verified_at);
        gate.mark_full_verified("us-east-1", verified_at, &verified_selectors);
        assert!(gate.region_is_fresh_for_selector("us-east-1", "selector-old", Instant::now()));
        assert!(!gate.region_is_fresh_for_selector("us-east-1", "selector-new", Instant::now()));
    }

    #[test]
    fn only_the_fast_tier_wakes_the_full_sweep() {
        let refresh = Arc::new(Notify::new());
        assert!(sweep_requested_by(VerificationTier::Fast, &refresh).is_some());
        assert!(sweep_requested_by(VerificationTier::Full, &refresh).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn admission_transients_retry_without_fatal_exit() {
        let (task, counters, mut fatal_rx, suspensions) = start_tier(
            VerificationTier::Fast,
            short_settings(),
            vec![incomplete(), incomplete(), incomplete()],
        );
        tokio::task::yield_now().await;
        advance(Duration::from_secs(1)).await;
        advance(Duration::from_secs(2)).await;
        advance(Duration::from_secs(4)).await;
        assert_eq!(counters.values().0, 3);
        assert_eq!(suspensions.load(std::sync::atomic::Ordering::Relaxed), 3);
        assert!(fatal_rx.try_recv().is_err());
        assert!(!task.is_finished());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_observation_does_not_cancel_the_fast_retry_needed_to_reopen() {
        let (tx, rx) = watch::channel(None);
        let (success_tx, mut successes) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_verification_tier_with(
            VerificationTier::Fast,
            "us-east-1".to_owned(),
            short_settings(),
            Arc::new(FailureCounters::default()),
            tx.clone(),
            rx,
            None,
            scripted_check(vec![incomplete(), Ok(())]),
            move |at, ()| {
                let _ = success_tx.send(at);
                async {}
            },
            |_| async { true },
            || async {},
        ));
        tokio::task::yield_now().await;
        let retry_at = Instant::now() + retry_backoff(1);
        advance(Duration::from_millis(500)).await;
        publish_fast_observation(&tx, Instant::now());
        tokio::task::yield_now().await;
        advance(Duration::from_millis(500)).await;
        assert_eq!(successes.try_recv(), Ok(retry_at));
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn fast_transients_close_the_region_and_never_exit() {
        let (task, counters, mut fatal_rx, suspensions) = start_tier(
            VerificationTier::Fast,
            short_settings(),
            vec![
                Ok(()),
                incomplete(),
                incomplete(),
                incomplete(),
                incomplete(),
            ],
        );
        tokio::task::yield_now().await;
        advance(Duration::from_secs(5)).await;
        advance(Duration::from_secs(1)).await;
        advance(Duration::from_secs(2)).await;
        assert_eq!(counters.values().0, 3);
        assert!(fatal_rx.try_recv().is_err());
        advance(Duration::from_secs(4)).await;
        assert_eq!(counters.values().0, 4);
        assert!(fatal_rx.try_recv().is_err());
        assert_eq!(suspensions.load(std::sync::atomic::Ordering::Relaxed), 4);
        advance(Duration::from_secs(2)).await;
        assert!(fatal_rx.try_recv().is_err());
        // The evidence expires at 15 s: the region is closed once more and
        // checked again at once, and the tier keeps running.
        advance(Duration::from_secs(1)).await;
        assert_eq!(suspensions.load(std::sync::atomic::Ordering::Relaxed), 5);
        advance(Duration::from_secs(600)).await;
        assert!(fatal_rx.try_recv().is_err());
        assert!(!task.is_finished());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn fast_success_resets_its_counter_and_keeps_the_gate_fresh() {
        let settings = short_settings();
        let gate = Arc::new(tokio::sync::RwLock::new(
            crate::bedrock_runtime::VerificationGate::default(),
        ));
        let started_at = Instant::now();
        gate.write()
            .await
            .mark_full_verified("us-east-1", started_at, &[]);
        let counters = Arc::new(FailureCounters::default());
        let (observations_tx, observations_rx) = watch::channel(None);
        let (fatal_tx, mut fatal_rx) = mpsc::unbounded_channel();
        let send_fatal = move |reason| {
            let _ = fatal_tx.send(reason);
            async { true }
        };
        let success_gate = Arc::clone(&gate);
        let mark_success = move |at| {
            let gate = Arc::clone(&success_gate);
            async move { gate.write().await.mark_fast_verified("us-east-1", at) }
        };
        let task = tokio::spawn(run_verification_tier_with(
            VerificationTier::Fast,
            "us-east-1".to_owned(),
            settings,
            Arc::clone(&counters),
            observations_tx,
            observations_rx,
            None,
            scripted_check(vec![Ok(()), incomplete(), Ok(()), incomplete()]),
            move |at, ()| mark_success(at),
            send_fatal,
            || async {},
        ));
        tokio::task::yield_now().await;
        advance(Duration::from_secs(5)).await;
        advance(Duration::from_secs(1)).await;
        assert_eq!(counters.values().0, 0);
        advance(Duration::from_secs(5)).await;
        advance(Duration::from_secs(1)).await;
        advance(Duration::from_secs(8)).await;
        assert!(gate
            .read()
            .await
            .region_is_fresh("us-east-1", Instant::now()));
        assert!(fatal_rx.try_recv().is_err());
        assert!(!task.is_finished());
        task.abort();
    }

    #[test]
    fn fast_success_does_not_reset_the_full_failure_counter() {
        let counters = FailureCounters::default();
        assert_eq!(counters.increment(VerificationTier::Full), 1);
        assert_eq!(counters.increment(VerificationTier::Full), 2);
        assert_eq!(counters.increment(VerificationTier::Fast), 1);
        counters.record_success(VerificationTier::Fast);
        assert_eq!(counters.values(), (0, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_fast_read_closes_the_region_at_the_original_freshness_deadline() {
        let expected_deadline = Instant::now() + short_settings().fast_freshness();
        let (task, _, mut fatal_rx, suspensions) =
            start_tier(VerificationTier::Fast, short_settings(), vec![Ok(())]);
        tokio::task::yield_now().await;
        advance(Duration::from_secs(5)).await;
        assert!(!task.is_finished());
        advance(Duration::from_secs(10)).await;
        assert_eq!(Instant::now(), expected_deadline);
        assert_eq!(suspensions.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(fatal_rx.try_recv().is_err());
        assert!(!task.is_finished());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn full_success_publishes_fast_freshness_without_completing_fast_admission() {
        let settings = short_settings();
        let counters = Arc::new(FailureCounters::default());
        let (observations_tx, mut observations_rx) = watch::channel(None);
        let (full_fatal_tx, _full_fatal_rx) = mpsc::unbounded_channel();
        let full_task = tokio::spawn(run_verification_tier_with(
            VerificationTier::Full,
            "us-east-1".to_owned(),
            settings,
            Arc::clone(&counters),
            observations_tx.clone(),
            watch::channel(None).1,
            None,
            scripted_check(vec![Ok(())]),
            |_, ()| async {},
            move |reason| {
                let _ = full_fatal_tx.send(reason);
                async { true }
            },
            || async {},
        ));
        let (fast_fatal_tx, mut fast_fatal_rx) = mpsc::unbounded_channel();
        let fast_suspensions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fast_counted = Arc::clone(&fast_suspensions);
        let fast_task = tokio::spawn(run_verification_tier_with(
            VerificationTier::Fast,
            "us-east-1".to_owned(),
            settings,
            counters,
            observations_tx,
            observations_rx.clone(),
            None,
            scripted_check(Vec::new()),
            |_, ()| async {},
            move |reason| {
                let _ = fast_fatal_tx.send(reason);
                async { true }
            },
            move || {
                fast_counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                async {}
            },
        ));
        tokio::task::yield_now().await;
        assert!(observations_rx.changed().await.is_ok());
        assert_eq!(*observations_rx.borrow_and_update(), Some(Instant::now()));
        advance(Duration::from_secs(14)).await;
        assert!(fast_fatal_rx.try_recv().is_err());
        advance(Duration::from_secs(1)).await;
        assert_eq!(
            fast_suspensions.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert!(fast_fatal_rx.try_recv().is_err());
        assert!(!fast_task.is_finished());
        fast_task.abort();
        full_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn full_tier_staleness_closes_the_region() {
        let (task, _, mut fatal_rx, suspensions) =
            start_tier(VerificationTier::Full, short_settings(), vec![Ok(())]);
        tokio::task::yield_now().await;
        advance(Duration::from_secs(60)).await;
        assert!(!task.is_finished());
        advance(Duration::from_secs(120)).await;
        assert_eq!(suspensions.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(fatal_rx.try_recv().is_err());
        assert!(!task.is_finished());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn full_tier_refresh_runs_before_its_interval_tick() {
        let counters = Arc::new(FailureCounters::default());
        let refresh = Arc::new(Notify::new());
        let calls = Arc::new(AtomicU32::new(0));
        let verify_calls = Arc::clone(&calls);
        let (observations_tx, observations_rx) = watch::channel(None);
        let (fatal_tx, _fatal_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_verification_tier_with(
            VerificationTier::Full,
            "us-east-1".to_owned(),
            short_settings(),
            counters,
            observations_tx,
            observations_rx,
            Some(Arc::clone(&refresh)),
            move || {
                verify_calls.fetch_add(1, Ordering::Relaxed);
                async { Ok(()) }
            },
            |_, ()| async {},
            move |reason| {
                let _ = fatal_tx.send(reason);
                async { true }
            },
            || async {},
        ));

        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        refresh.notify_one();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn removed_regions_abort_their_tasks_before_later_findings_are_reported() {
        struct AbortMarker(Arc<std::sync::atomic::AtomicBool>);

        impl Drop for AbortMarker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let mut active = BTreeMap::new();
        let (fatal_tx, mut fatal_rx) = mpsc::unbounded_channel();
        let aborted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task_aborted = Arc::clone(&aborted);
        let task_changes = reconcile_region_task_handles(
            &mut active,
            BTreeMap::from([(
                "us-east-1".to_owned(),
                region_inputs(&["model-a"], &["none"]),
            )]),
            move |_, _, _| {
                let tx = fatal_tx.clone();
                let marker = AbortMarker(Arc::clone(&task_aborted));
                tokio::spawn(async move {
                    let _marker = marker;
                    time::sleep(Duration::from_secs(30)).await;
                    let _ = tx.send(FatalVerificationReason::FullDefinitive);
                })
            },
        );
        assert_eq!(task_changes.current_regions, vec!["us-east-1".to_owned()]);
        tokio::task::yield_now().await;
        reconcile_region_task_handles(&mut active, BTreeMap::new(), |_, _, _| {
            tokio::spawn(async {})
        });
        time::advance(Duration::from_secs(30)).await;
        tokio::task::yield_now().await;
        assert!(aborted.load(Ordering::Relaxed));
        assert!(active.is_empty());
        assert!(fatal_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn verification_input_change_notifies_the_region_full_tier() {
        let mut active = BTreeMap::new();
        reconcile_region_task_handles(
            &mut active,
            BTreeMap::from([(
                "us-east-1".to_owned(),
                region_inputs(&["model-a"], &["none"]),
            )]),
            |_, _, _| tokio::spawn(std::future::pending()),
        );
        let refresh = Arc::clone(
            &active
                .get("us-east-1")
                .expect("active region task")
                .full_refresh,
        );

        reconcile_region_task_handles(
            &mut active,
            BTreeMap::from([(
                "us-east-1".to_owned(),
                region_inputs(&["model-a"], &["default"]),
            )]),
            |_, _, _| tokio::spawn(std::future::pending()),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), refresh.notified())
                .await
                .is_ok(),
            "the updated selector or retention mode set wakes the full tier"
        );
        for task in active.into_values() {
            task.task.abort();
        }
    }
}
