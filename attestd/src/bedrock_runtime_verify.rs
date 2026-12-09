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
    classify_verification_error, BedrockCredentials, BedrockVerifier, VerificationFailureKind,
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
    time::{self, Instant, Interval, MissedTickBehavior},
};

use crate::bedrock_runtime::BedrockRuntimeState;

const DEFAULT_FAST_INTERVAL_SECS: u64 = 15;
const MIN_FAST_INTERVAL_SECS: u64 = 5;
const DEFAULT_FULL_INTERVAL_SECS: u64 = 240;
const MIN_FULL_INTERVAL_SECS: u64 = 60;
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
    /// Read verification settings from the process environment and apply their floors.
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

    fn from_values(fast: Option<&str>, full: Option<&str>, limit: Option<&str>) -> Result<Self> {
        Ok(Self {
            fast_interval: Duration::from_secs(parse_u64_setting(
                FAST_INTERVAL_ENV,
                fast,
                DEFAULT_FAST_INTERVAL_SECS,
                MIN_FAST_INTERVAL_SECS,
            )?),
            full_interval: Duration::from_secs(parse_u64_setting(
                FULL_INTERVAL_ENV,
                full,
                DEFAULT_FULL_INTERVAL_SECS,
                MIN_FULL_INTERVAL_SECS,
            )?),
            transient_failure_limit: parse_u32_setting(
                TRANSIENT_LIMIT_ENV,
                limit,
                DEFAULT_TRANSIENT_FAILURE_LIMIT,
                MIN_TRANSIENT_FAILURE_LIMIT,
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

fn parse_u64_setting(name: &str, value: Option<&str>, default: u64, floor: u64) -> Result<u64> {
    let Some(value) = value else {
        return Ok(default);
    };
    let parsed = value
        .parse::<u64>()
        .with_context(|| format!("{name} must be an integer number of seconds"))?;
    if parsed < floor {
        tracing::warn!(
            name,
            configured = parsed,
            floor,
            "Bedrock verification setting is below its floor"
        );
        Ok(floor)
    } else {
        Ok(parsed)
    }
}

fn parse_u32_setting(name: &str, value: Option<&str>, default: u32, floor: u32) -> Result<u32> {
    let Some(value) = value else {
        return Ok(default);
    };
    let parsed = value
        .parse::<u32>()
        .with_context(|| format!("{name} must be a positive integer"))?;
    if parsed < floor {
        tracing::warn!(
            name,
            configured = parsed,
            floor,
            "Bedrock verification setting is below its floor"
        );
        Ok(floor)
    } else {
        Ok(parsed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatalVerificationReason {
    AdmissionDefinitive,
    FastDefinitive,
    FullDefinitive,
    FastStale,
    FullStale,
    SupervisorStopped,
}

impl FatalVerificationReason {
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::AdmissionDefinitive => "Bedrock Runtime region admission failed definitively",
            Self::FastDefinitive => "Bedrock Runtime fast verification failed definitively",
            Self::FullDefinitive => "Bedrock Runtime full verification failed definitively",
            Self::FastStale => "Bedrock Runtime fast verification became stale",
            Self::FullStale => "Bedrock Runtime full verification became stale",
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

    const fn stale_reason(self) -> FatalVerificationReason {
        match self {
            Self::Fast => FatalVerificationReason::FastStale,
            Self::Full => FatalVerificationReason::FullStale,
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

enum CheckOutcome {
    Result(anyhow::Result<()>),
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
async fn run_verification_tier_with<F, Fut, S, SFut, R, RFut>(
    tier: VerificationTier,
    region: String,
    settings: BedrockVerificationSettings,
    counters: Arc<FailureCounters>,
    fast_observation_tx: watch::Sender<Option<Instant>>,
    mut fast_observation_rx: watch::Receiver<Option<Instant>>,
    mut verify: F,
    mut on_success: S,
    mut send_fatal: R,
) -> FatalVerificationReason
where
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = anyhow::Result<()>> + Send,
    S: FnMut(Instant) -> SFut + Send,
    SFut: Future<Output = ()> + Send,
    R: FnMut(FatalVerificationReason) -> RFut + Send,
    RFut: Future<Output = ()> + Send,
{
    let freshness = tier.freshness(settings);
    let interval_duration = tier.interval(settings);
    let mut interval = None;
    let mut last_success = None;
    let mut tier_passed = false;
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
        )
        .await
        .is_err()
        {
            let reason = tier.stale_reason();
            send_fatal(reason).await;
            return reason;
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
                let reason = tier.stale_reason();
                send_fatal(reason).await;
                return reason;
            }
            CheckOutcome::Result(Ok(())) => {
                on_success(started_at).await;
                publish_fast_observation(&fast_observation_tx, started_at);
                counters.record_success(tier);
                tier_passed = true;
                last_success = Some(started_at);
                retry_after = None;
                interval = Some(poll_interval(
                    started_at + interval_duration,
                    interval_duration,
                ));
            }
            CheckOutcome::Result(Err(err)) => {
                if classify_verification_error(&err) == VerificationFailureKind::Definitive {
                    let reason = if tier_passed {
                        tier.definitive_reason()
                    } else {
                        FatalVerificationReason::AdmissionDefinitive
                    };
                    tracing::error!(
                        region,
                        tier = tier.label(),
                        error = %format!("{err:#}"),
                        "Bedrock Runtime verification failed definitively"
                    );
                    send_fatal(reason).await;
                    return reason;
                }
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
) -> Result<()> {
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
        if let Some(delay) = retry_after.take() {
            let wake_at = Instant::now() + delay;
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
async fn check_until_deadline<Fut>(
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
) -> CheckOutcome
where
    Fut: Future<Output = anyhow::Result<()>>,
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
    let mut active_tasks = BTreeMap::<String, JoinHandle<()>>::new();
    loop {
        let inputs = state.verification_inputs().await;
        let changes =
            reconcile_region_task_handles(&mut active_tasks, inputs, |region, _selectors| {
                let state = state.clone();
                let verifier = Arc::clone(&verifier);
                let fatal_tx = fatal_tx.clone();
                tokio::spawn(async move {
                    run_region_verification(state, verifier, region, settings, fatal_tx).await;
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

fn reconcile_region_task_handles<F>(
    active: &mut BTreeMap<String, JoinHandle<()>>,
    desired: BTreeMap<String, Vec<String>>,
    mut start: F,
) -> RegionTaskChanges
where
    F: FnMut(String, Vec<String>) -> JoinHandle<()>,
{
    let current_regions = desired.keys().cloned().collect::<Vec<_>>();
    let removed = active
        .keys()
        .filter(|region| !desired.contains_key(*region))
        .cloned()
        .collect::<Vec<_>>();
    for region in removed {
        if let Some(task) = active.remove(&region) {
            task.abort();
        }
    }
    for (region, selectors) in desired {
        if !active.contains_key(&region) {
            active.insert(region.clone(), start(region, selectors));
        }
    }
    RegionTaskChanges { current_regions }
}

async fn run_region_verification(
    state: BedrockRuntimeState,
    verifier: Arc<BedrockVerifier>,
    region: String,
    settings: BedrockVerificationSettings,
    fatal_tx: mpsc::UnboundedSender<FatalVerificationReason>,
) {
    let credentials = state.verification_credentials();
    let counters = Arc::new(FailureCounters::default());
    let (fast_observation_tx, fast_observation_rx) = watch::channel(None);

    let fast_state = state.clone();
    let fast_region = region.clone();
    let fast_verifier = Arc::clone(&verifier);
    let fast_credentials = Arc::clone(&credentials);
    let fast_check = move || {
        let verifier = Arc::clone(&fast_verifier);
        let credentials = Arc::clone(&fast_credentials);
        let region = fast_region.clone();
        async move {
            verifier
                .verify_capture_settings(&credentials, &region)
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
    let full_check = move || {
        let state = full_state.clone();
        let verifier = Arc::clone(&full_verifier);
        let credentials = Arc::clone(&full_credentials);
        let region = full_region.clone();
        async move { verify_full_region(&state, &verifier, &credentials, &region, settings).await }
    };
    let full_mark_state = state.clone();
    let full_mark_region = region.clone();
    let full_mark = move |at| {
        let state = full_mark_state.clone();
        let region = full_mark_region.clone();
        async move { state.mark_full_verified(&region, at).await }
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
        fast_check,
        fast_mark,
        fast_report,
    );
    let full_loop = run_verification_tier_with(
        VerificationTier::Full,
        region.clone(),
        settings,
        counters,
        fast_observation_tx,
        watch::channel(None).1,
        full_check,
        full_mark,
        full_report,
    );
    tokio::pin!(fast_loop, full_loop);
    tokio::select! {
        _ = &mut fast_loop => {}
        _ = &mut full_loop => {}
    }
}

async fn send_fatal_if_region_is_served(
    state: &BedrockRuntimeState,
    region: &str,
    fatal_tx: &mpsc::UnboundedSender<FatalVerificationReason>,
    reason: FatalVerificationReason,
) {
    state
        .report_fatal_if_region_is_served(region, || {
            let _ = fatal_tx.send(reason);
        })
        .await;
}

async fn verify_full_region(
    state: &BedrockRuntimeState,
    verifier: &BedrockVerifier,
    credentials: &BedrockCredentials,
    region: &str,
    settings: BedrockVerificationSettings,
) -> anyhow::Result<()> {
    let selectors = state.selectors_for_region(region).await;
    verify_full_sweep_with(
        || verifier.verify_region(credentials, region, &selectors),
        || async {
            let anchor = SystemTime::now()
                .checked_sub(settings.change_history_window())
                .unwrap_or(UNIX_EPOCH);
            verifier
                .verify_since(credentials, region, anchor)
                .await
                .map(|_| ())
        },
    )
    .await
}

async fn verify_full_sweep_with<RegionCheck, RegionFuture, HistoryCheck, HistoryFuture>(
    verify_region: RegionCheck,
    verify_history: HistoryCheck,
) -> anyhow::Result<()>
where
    RegionCheck: FnOnce() -> RegionFuture,
    RegionFuture: Future<Output = anyhow::Result<()>>,
    HistoryCheck: FnOnce() -> HistoryFuture,
    HistoryFuture: Future<Output = anyhow::Result<()>>,
{
    verify_region().await?;
    verify_history().await?;
    Ok(())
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

    fn short_settings() -> BedrockVerificationSettings {
        BedrockVerificationSettings {
            fast_interval: Duration::from_secs(5),
            full_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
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
    ) {
        let counters = Arc::new(FailureCounters::default());
        let (fast_observation_tx, fast_observation_rx) = watch::channel(None);
        let (fatal_tx, fatal_rx) = mpsc::unbounded_channel();
        let send_fatal = move |reason| {
            let _ = fatal_tx.send(reason);
            async {}
        };
        let task = tokio::spawn(run_verification_tier_with(
            tier,
            "us-east-1".to_owned(),
            settings,
            Arc::clone(&counters),
            fast_observation_tx,
            fast_observation_rx,
            scripted_check(results),
            |_| async {},
            send_fatal,
        ));
        (task, counters, fatal_rx)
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

        let longer = BedrockVerificationSettings::from_values(None, Some("2400"), None)
            .expect("long interval parses");
        assert_eq!(longer.full_freshness(), Duration::from_mins(81));
        assert_eq!(longer.change_history_window(), Duration::from_mins(111));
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
    }

    #[tokio::test(start_paused = true)]
    async fn definitive_admission_failure_is_sent_as_fatal() {
        let (task, _, mut fatal_rx) =
            start_tier(VerificationTier::Fast, short_settings(), vec![finding()]);
        assert_eq!(
            fatal_rx.recv().await,
            Some(FatalVerificationReason::AdmissionDefinitive)
        );
        assert_eq!(
            task.await.expect("admission task"),
            FatalVerificationReason::AdmissionDefinitive
        );
    }

    #[tokio::test(start_paused = true)]
    async fn definitive_fast_failure_after_admission_is_sent_as_fatal() {
        let (task, _, mut fatal_rx) = start_tier(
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
        let (task, _, mut fatal_rx) = start_tier(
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
                    || async { Ok(()) },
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
            async {}
        };
        let task = tokio::spawn(run_verification_tier_with(
            VerificationTier::Full,
            "us-east-1".to_owned(),
            short_settings(),
            counters,
            observations_tx,
            observations_rx,
            verify,
            |_| async {},
            send_fatal,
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

    #[tokio::test(start_paused = true)]
    async fn admission_transients_retry_without_fatal_exit() {
        let (task, counters, mut fatal_rx) = start_tier(
            VerificationTier::Fast,
            short_settings(),
            vec![incomplete(), incomplete(), incomplete()],
        );
        tokio::task::yield_now().await;
        advance(Duration::from_secs(1)).await;
        advance(Duration::from_secs(2)).await;
        advance(Duration::from_secs(4)).await;
        assert_eq!(counters.values().0, 3);
        assert!(fatal_rx.try_recv().is_err());
        assert!(!task.is_finished());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn fast_transients_warn_at_threshold_but_fatal_only_at_freshness_deadline() {
        let (task, counters, mut fatal_rx) = start_tier(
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
        advance(Duration::from_secs(2)).await;
        assert!(fatal_rx.try_recv().is_err());
        advance(Duration::from_secs(1)).await;
        assert_eq!(
            fatal_rx.recv().await,
            Some(FatalVerificationReason::FastStale)
        );
        assert_eq!(
            task.await.expect("fast transient task"),
            FatalVerificationReason::FastStale
        );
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
            .mark_full_verified("us-east-1", started_at);
        let counters = Arc::new(FailureCounters::default());
        let (observations_tx, observations_rx) = watch::channel(None);
        let (fatal_tx, mut fatal_rx) = mpsc::unbounded_channel();
        let send_fatal = move |reason| {
            let _ = fatal_tx.send(reason);
            async {}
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
            scripted_check(vec![Ok(()), incomplete(), Ok(()), incomplete()]),
            mark_success,
            send_fatal,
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
    async fn stalled_fast_read_fails_at_the_original_freshness_deadline() {
        let expected_deadline = Instant::now() + short_settings().fast_freshness();
        let (task, _, mut fatal_rx) =
            start_tier(VerificationTier::Fast, short_settings(), vec![Ok(())]);
        tokio::task::yield_now().await;
        advance(Duration::from_secs(5)).await;
        assert!(!task.is_finished());
        advance(Duration::from_secs(10)).await;
        assert_eq!(Instant::now(), expected_deadline);
        assert_eq!(
            fatal_rx.recv().await,
            Some(FatalVerificationReason::FastStale)
        );
        assert_eq!(
            task.await.expect("stalled fast task"),
            FatalVerificationReason::FastStale
        );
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
            scripted_check(vec![Ok(())]),
            |_| async {},
            move |reason| {
                let _ = full_fatal_tx.send(reason);
                async {}
            },
        ));
        let (fast_fatal_tx, mut fast_fatal_rx) = mpsc::unbounded_channel();
        let fast_task = tokio::spawn(run_verification_tier_with(
            VerificationTier::Fast,
            "us-east-1".to_owned(),
            settings,
            counters,
            observations_tx,
            observations_rx.clone(),
            scripted_check(Vec::new()),
            |_| async {},
            move |reason| {
                let _ = fast_fatal_tx.send(reason);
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
            fast_fatal_rx.recv().await,
            Some(FatalVerificationReason::FastStale)
        );
        assert_eq!(
            fast_task.await.expect("fast admission task"),
            FatalVerificationReason::FastStale
        );
        full_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn full_tier_staleness_is_fatal() {
        let (task, _, mut fatal_rx) =
            start_tier(VerificationTier::Full, short_settings(), vec![Ok(())]);
        tokio::task::yield_now().await;
        advance(Duration::from_secs(60)).await;
        assert!(!task.is_finished());
        advance(Duration::from_secs(120)).await;
        assert_eq!(
            fatal_rx.recv().await,
            Some(FatalVerificationReason::FullStale)
        );
        assert_eq!(
            task.await.expect("stalled full task"),
            FatalVerificationReason::FullStale
        );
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
            BTreeMap::from([("us-east-1".to_owned(), vec!["model-a".to_owned()])]),
            move |_, _| {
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
        reconcile_region_task_handles(&mut active, BTreeMap::new(), |_, _| tokio::spawn(async {}));
        time::advance(Duration::from_secs(30)).await;
        tokio::task::yield_now().await;
        assert!(aborted.load(Ordering::Relaxed));
        assert!(active.is_empty());
        assert!(fatal_rx.try_recv().is_err());
    }
}
