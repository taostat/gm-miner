//! Periodic regional verification for the Bedrock Runtime adapter.

use std::{
    collections::BTreeMap,
    future::Future,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::{Duration, SystemTime},
};

#[cfg(test)]
use gm_bedrock_verify::VerificationError;
use gm_bedrock_verify::{
    classify_verification_error, runtime_boot_history_anchor, BedrockCredentials, BedrockVerifier,
    OnIncomplete, VerificationFailureKind,
};
use tokio::{
    sync::{mpsc, Mutex, Notify},
    task::JoinHandle,
    time::{self, Instant},
};

use crate::bedrock_runtime::BedrockRuntimeState;
use gm_bedrock_verify::RegionVerificationInputs;

const DEFAULT_FAST_INTERVAL: Duration = Duration::from_secs(15);
const DEFAULT_FULL_INTERVAL: Duration = Duration::from_secs(240);
const FULL_FRESHNESS_SLACK: Duration = Duration::from_secs(60);
const MAX_RETRY_DELAY_SECS: u64 = 30;

/// Runtime verification polling and evidence freshness settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BedrockVerificationSettings {
    pub(crate) fast_interval: Duration,
    pub(crate) full_interval: Duration,
}

impl Default for BedrockVerificationSettings {
    fn default() -> Self {
        Self {
            fast_interval: DEFAULT_FAST_INTERVAL,
            full_interval: DEFAULT_FULL_INTERVAL,
        }
    }
}

impl BedrockVerificationSettings {
    pub(crate) fn fast_freshness(self) -> Duration {
        self.fast_interval.saturating_mul(3)
    }

    pub(crate) fn full_freshness(self) -> Duration {
        self.full_interval
            .saturating_mul(2)
            .saturating_add(FULL_FRESHNESS_SLACK)
    }
}

#[derive(Default)]
struct HistoryProgress {
    last_successful_check: Option<SystemTime>,
}

impl HistoryProgress {
    fn anchor(&self, now: SystemTime) -> SystemTime {
        self.last_successful_check
            .unwrap_or_else(|| runtime_boot_history_anchor(now))
    }

    fn record_success(&mut self, at: SystemTime) {
        self.last_successful_check = Some(at);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatalVerificationReason {
    FastDefinitive,
    FullDefinitive,
    SupervisorStopped,
}

impl FatalVerificationReason {
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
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
    // `try_update` exceeds this crate's MSRV; keep the older atomic API here.
    #[expect(deprecated, reason = "fetch_update is needed for the crate's MSRV")]
    fn increment(&self, tier: VerificationTier) -> u32 {
        let counter = match tier {
            VerificationTier::Fast => &self.fast,
            VerificationTier::Full => &self.full,
        };
        let previous = counter
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_add(1))
            })
            .unwrap_or_else(|current| current);
        previous.saturating_add(1)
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

struct VerificationTierTask<F, S, R, T> {
    tier: VerificationTier,
    region: String,
    settings: BedrockVerificationSettings,
    counters: Arc<FailureCounters>,
    refresh: Arc<Notify>,
    verify: F,
    on_success: S,
    send_fatal: R,
    on_transient: T,
}

fn retry_backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(5);
    let seconds = 1_u64
        .checked_shl(shift)
        .unwrap_or(MAX_RETRY_DELAY_SECS)
        .min(MAX_RETRY_DELAY_SECS);
    Duration::from_secs(seconds)
}

fn log_transient_failure(region: &str, tier: VerificationTier, failures: u32) {
    tracing::warn!(
        region,
        tier = tier.label(),
        failures,
        "Bedrock Runtime verification encountered a transient failure"
    );
}

async fn run_verification_tier_with<Evidence, F, Fut, S, SFut, R, RFut, T, TFut>(
    task: VerificationTierTask<F, S, R, T>,
) -> FatalVerificationReason
where
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = anyhow::Result<Evidence>> + Send,
    Evidence: Send,
    S: FnMut(Instant, Evidence) -> SFut + Send,
    SFut: Future<Output = ()> + Send,
    R: FnMut(Instant, FatalVerificationReason) -> RFut + Send,
    RFut: Future<Output = bool> + Send,
    T: FnMut() -> TFut + Send,
    TFut: Future<Output = ()> + Send,
{
    let VerificationTierTask {
        tier,
        region,
        settings,
        counters,
        refresh,
        mut verify,
        mut on_success,
        mut send_fatal,
        mut on_transient,
    } = task;
    let interval = tier.interval(settings);
    let mut next_check = Instant::now();

    loop {
        if Instant::now() < next_check {
            tokio::select! {
                () = time::sleep_until(next_check) => {}
                () = refresh.notified() => {}
            }
        }
        let started_at = Instant::now();
        match verify().await {
            Ok(evidence) => {
                on_success(started_at, evidence).await;
                counters.record_success(tier);
                next_check = started_at + interval;
            }
            Err(err)
                if classify_verification_error(&err) == VerificationFailureKind::Definitive =>
            {
                let reason = tier.definitive_reason();
                if send_fatal(started_at, reason).await {
                    return reason;
                }
                let delay = retry_backoff(counters.increment(tier));
                tracing::warn!(
                    region,
                    tier = tier.label(),
                    ?delay,
                    "Bedrock Runtime region awaiting admission"
                );
                next_check = Instant::now() + delay;
            }
            Err(_) => {
                on_transient().await;
                let failures = counters.increment(tier);
                log_transient_failure(&region, tier, failures);
                time::sleep(retry_backoff(failures)).await;
                discard_pending_refresh(&refresh);
                next_check = Instant::now();
            }
        }
    }
}

fn discard_pending_refresh(refresh: &Notify) {
    use futures_util::FutureExt as _;
    let _ = refresh.notified().now_or_never();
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
        let inputs = state.reconcile_verification_regions().await;
        reconcile_region_task_handles(
            &mut active_tasks,
            inputs,
            |region, _, fast_refresh, full_refresh| {
                let task = RegionTask {
                    state: state.clone(),
                    verifier: Arc::clone(&verifier),
                    credentials: state.verification_credentials(),
                    region,
                    settings,
                    history_lock: Arc::clone(&history_lock),
                    history_progress: Mutex::new(HistoryProgress::default()),
                    fatal_tx: fatal_tx.clone(),
                };
                tokio::spawn(task.run(fast_refresh, full_refresh))
            },
        );
        if updates.changed().await.is_err() {
            return;
        }
    }
}

struct ActiveRegionTask {
    inputs: RegionVerificationInputs,
    fast_refresh: Arc<Notify>,
    full_refresh: Arc<Notify>,
    task: JoinHandle<()>,
}

fn reconcile_region_task_handles<F>(
    active: &mut BTreeMap<String, ActiveRegionTask>,
    desired: BTreeMap<String, RegionVerificationInputs>,
    mut start: F,
) where
    F: FnMut(String, RegionVerificationInputs, Arc<Notify>, Arc<Notify>) -> JoinHandle<()>,
{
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
                task.fast_refresh.notify_one();
                task.full_refresh.notify_one();
            }
        } else {
            let fast_refresh = Arc::new(Notify::new());
            let full_refresh = Arc::new(Notify::new());
            let handle = start(
                region.clone(),
                inputs.clone(),
                Arc::clone(&fast_refresh),
                Arc::clone(&full_refresh),
            );
            active.insert(
                region,
                ActiveRegionTask {
                    inputs,
                    fast_refresh,
                    full_refresh,
                    task: handle,
                },
            );
        }
    }
}

struct RegionTask {
    state: BedrockRuntimeState,
    verifier: Arc<BedrockVerifier>,
    credentials: Arc<BedrockCredentials>,
    region: String,
    settings: BedrockVerificationSettings,
    history_lock: Arc<Mutex<()>>,
    history_progress: Mutex<HistoryProgress>,
    fatal_tx: mpsc::UnboundedSender<FatalVerificationReason>,
}

impl RegionTask {
    async fn run(self, fast_refresh: Arc<Notify>, full_refresh: Arc<Notify>) {
        let counters = Arc::new(FailureCounters::default());
        let fast_suspend =
            suspend_on_transient(&self.state, &self.region, Some(&full_refresh)).await;
        let full_suspend = suspend_on_transient(&self.state, &self.region, None).await;
        let report = |at, reason| {
            send_fatal_if_region_is_served(&self.state, &self.region, at, &self.fatal_tx, reason)
        };
        let fast = run_verification_tier_with(VerificationTierTask {
            tier: VerificationTier::Fast,
            region: self.region.clone(),
            settings: self.settings,
            counters: Arc::clone(&counters),
            refresh: Arc::clone(&fast_refresh),
            verify: || self.verify_fast(&*fast_suspend),
            on_success: |at, ()| {
                self.state
                    .mark_fast_verified_for_refresh(&self.region, at, &fast_refresh)
            },
            send_fatal: report,
            on_transient: || async { fast_suspend() },
        });
        let full = run_verification_tier_with(VerificationTierTask {
            tier: VerificationTier::Full,
            region: self.region.clone(),
            settings: self.settings,
            counters,
            refresh: Arc::clone(&full_refresh),
            verify: || self.verify_full(&*full_suspend),
            on_success: |at, selectors| self.mark_full(at, selectors, &full_refresh),
            send_fatal: report,
            on_transient: || async { full_suspend() },
        });
        tokio::select! {
            _ = fast => {}
            _ = full => {}
        }
    }

    async fn mark_full(&self, at: Instant, selectors: Vec<String>, refresh: &Notify) {
        self.state
            .mark_full_verified(&self.region, at, &selectors, refresh)
            .await;
    }

    async fn inputs(&self) -> anyhow::Result<RegionVerificationInputs> {
        self.state
            .verification_input_for_region(&self.region)
            .await
            .ok_or_else(|| {
                gm_bedrock_verify::VerificationError::Incomplete("region removed".to_owned()).into()
            })
    }

    async fn verify_fast(&self, on_incomplete: &OnIncomplete<'_>) -> anyhow::Result<()> {
        let inputs = self.inputs().await?;
        self.verifier
            .verify_capture_settings_with_retention_modes(
                &self.credentials,
                &self.region,
                &inputs.retention_mode_refs(),
                on_incomplete,
            )
            .await
    }

    async fn verify_full(&self, on_incomplete: &OnIncomplete<'_>) -> anyhow::Result<Vec<String>> {
        let inputs = self.inputs().await?;
        let modes = inputs.retention_mode_refs();
        self.verifier
            .verify_region_with_binding_inputs(
                &self.credentials,
                &self.region,
                &inputs,
                on_incomplete,
            )
            .await?;
        let _guard = self.history_lock.lock().await;
        let check_started_at = SystemTime::now();
        let anchor = self.history_progress.lock().await.anchor(check_started_at);
        self.verifier
            .verify_since_at_with_retention_modes(
                &self.credentials,
                &self.region,
                anchor,
                check_started_at,
                &modes,
                on_incomplete,
            )
            .await?;
        self.history_progress
            .lock()
            .await
            .record_success(check_started_at);
        Ok(inputs.selectors)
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
    started_at: Instant,
    fatal_tx: &mpsc::UnboundedSender<FatalVerificationReason>,
    reason: FatalVerificationReason,
) -> bool {
    let mut was_admitted = false;
    state
        .report_fatal_if_region_is_served_since(region, started_at, |admitted| {
            was_admitted = admitted;
            if admitted {
                let _ = fatal_tx.send(reason);
            }
        })
        .await;
    was_admitted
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
        sync::{Arc, Mutex as StdMutex},
    };

    use tokio::sync::Mutex as TokioMutex;

    use super::*;
    use futures_util::FutureExt as _;

    fn short_settings() -> BedrockVerificationSettings {
        BedrockVerificationSettings {
            fast_interval: Duration::from_secs(5),
            full_interval: Duration::from_secs(60),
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
        started: Option<mpsc::UnboundedSender<Instant>>,
    ) -> impl FnMut() -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>> + Send {
        let results = Arc::new(StdMutex::new(VecDeque::from(results)));
        move || {
            if let Some(started) = &started {
                let _ = started.send(Instant::now());
            }
            let result = results.lock().expect("script lock").pop_front();
            match result {
                Some(result) => Box::pin(async move { result.map_err(anyhow::Error::from) }),
                None => Box::pin(std::future::pending()),
            }
        }
    }

    #[expect(
        clippy::type_complexity,
        reason = "the scripted tier harness returns its task and observation channels"
    )]
    fn start_tier(
        tier: VerificationTier,
        settings: BedrockVerificationSettings,
        results: Vec<std::result::Result<(), VerificationError>>,
        fatal: bool,
    ) -> (
        JoinHandle<FatalVerificationReason>,
        Arc<FailureCounters>,
        mpsc::UnboundedReceiver<FatalVerificationReason>,
        mpsc::UnboundedReceiver<Instant>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let suspensions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&suspensions);
        let counters = Arc::new(FailureCounters::default());
        let refresh = Arc::new(Notify::new());
        let (fatal_tx, fatal_rx) = mpsc::unbounded_channel();
        let (started_tx, started_rx) = mpsc::unbounded_channel();
        let send_fatal = move |_, reason| {
            if fatal {
                let _ = fatal_tx.send(reason);
            }
            async move { fatal }
        };
        let task = tokio::spawn(run_verification_tier_with(VerificationTierTask {
            tier,
            region: "us-east-1".to_owned(),
            settings,
            counters: Arc::clone(&counters),
            refresh,
            verify: scripted_check(results, Some(started_tx)),
            on_success: |_, ()| async {},
            send_fatal,
            on_transient: move || {
                counted.fetch_add(1, Ordering::Relaxed);
                async {}
            },
        }));
        (task, counters, fatal_rx, started_rx, suspensions)
    }

    async fn advance(duration: Duration) {
        time::advance(duration).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }

    #[test]
    fn settings_use_fixed_defaults_and_derive_freshness() {
        let settings = BedrockVerificationSettings::default();
        assert_eq!(settings.fast_freshness(), Duration::from_secs(45));
        assert_eq!(settings.full_freshness(), Duration::from_secs(540));
    }

    #[test]
    fn history_checks_start_with_full_lookback_then_use_the_last_success() {
        let now = SystemTime::now();
        let mut progress = HistoryProgress::default();
        let initial_anchor = progress.anchor(now);
        assert_eq!(
            initial_anchor.checked_sub(gm_bedrock_verify::VERIFY_OVERLAP),
            now.checked_sub(gm_bedrock_verify::CLOUDTRAIL_HISTORY_LOOKBACK)
        );

        progress.record_success(now);
        let next_check = now + Duration::from_mins(4);
        assert_eq!(
            progress.anchor(next_check) - gm_bedrock_verify::VERIFY_OVERLAP,
            now - Duration::from_mins(15)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_transient_keeps_the_region_closed_until_both_tiers_pass_again() {
        let mut gate = crate::bedrock_runtime::VerificationGate::default();
        let now = Instant::now();
        gate.mark_fast_verified("us-east-1", now);
        gate.mark_full_verified("us-east-1", now, &["selector".to_owned()]);
        assert!(gate.region_is_fresh("us-east-1", Instant::now()));

        let gate = Arc::new(tokio::sync::RwLock::new(gate));
        let (success_tx, mut successes) = mpsc::unbounded_channel();
        let gate_for_check = Arc::clone(&gate);
        let (started_tx, _started_rx) = mpsc::unbounded_channel();
        let verify = scripted_check(vec![incomplete(), Ok(())], Some(started_tx));
        let gate_for_transient = Arc::clone(&gate);
        let gate_for_success = Arc::clone(&gate);
        let refresh = Arc::new(Notify::new());
        let task = tokio::spawn(run_verification_tier_with(VerificationTierTask {
            tier: VerificationTier::Fast,
            region: "us-east-1".to_owned(),
            settings: short_settings(),
            counters: Arc::new(FailureCounters::default()),
            refresh,
            verify,
            on_success: move |at, ()| {
                let gate = Arc::clone(&gate_for_success);
                let success_tx = success_tx.clone();
                async move {
                    gate.write().await.mark_fast_verified("us-east-1", at);
                    let _ = success_tx.send(at);
                }
            },
            send_fatal: |_, _| async { false },
            on_transient: move || {
                let gate = Arc::clone(&gate_for_transient);
                async move { gate.write().await.suspend("us-east-1", Instant::now()) }
            },
        }));
        tokio::task::yield_now().await;
        advance(Duration::from_secs(1)).await;
        successes.try_recv().expect("fast retry passed");
        assert!(!gate
            .read()
            .await
            .region_is_fresh("us-east-1", Instant::now()));
        gate.write().await.mark_full_verified(
            "us-east-1",
            Instant::now(),
            &["selector".to_owned()],
        );
        assert!(gate
            .read()
            .await
            .region_is_fresh("us-east-1", Instant::now()));
        assert!(gate_for_check
            .read()
            .await
            .region_is_fresh("us-east-1", Instant::now()));
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn transient_retry_waits_before_the_next_full_sweep() {
        let (task, counters, mut fatal_rx, mut started, suspensions) = start_tier(
            VerificationTier::Full,
            short_settings(),
            vec![incomplete(), Ok(())],
            false,
        );
        tokio::task::yield_now().await;
        let first = started.try_recv().expect("first sweep started");
        advance(Duration::from_millis(999)).await;
        assert!(started.try_recv().is_err());
        advance(Duration::from_millis(1)).await;
        let retry = started.try_recv().expect("retry started after backoff");
        assert!(retry.duration_since(first) >= Duration::from_secs(1));
        assert_eq!(counters.values(), (0, 0));
        assert_eq!(suspensions.load(Ordering::Relaxed), 1);
        assert!(fatal_rx.try_recv().is_err());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn an_unadmitted_definitive_result_retries_without_fatal_exit_or_long_sleep() {
        let (task, _, mut fatal_rx, mut started, _) = start_tier(
            VerificationTier::Fast,
            short_settings(),
            vec![finding(), Ok(())],
            false,
        );
        tokio::task::yield_now().await;
        let first = started.try_recv().expect("first check started");
        assert!(fatal_rx.try_recv().is_err());
        advance(Duration::from_millis(999)).await;
        assert!(started.try_recv().is_err());
        advance(Duration::from_millis(1)).await;
        let retry = started
            .try_recv()
            .expect("input retry did not wait for history lookback");
        assert!(retry.duration_since(first) >= Duration::from_secs(1));
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn boot_history_lookup_error_keeps_the_region_closed() {
        let region = "us-east-1";
        let mut initial_gate = crate::bedrock_runtime::VerificationGate::default();
        initial_gate.mark_fast_verified(region, Instant::now());
        let gate = Arc::new(tokio::sync::RwLock::new(initial_gate));
        let (fatal_tx, mut fatal_rx) = mpsc::unbounded_channel();
        let (started_tx, mut started_rx) = mpsc::unbounded_channel();
        let gate_for_success = Arc::clone(&gate);
        let task = tokio::spawn(run_verification_tier_with(VerificationTierTask {
            tier: VerificationTier::Full,
            region: region.to_owned(),
            settings: short_settings(),
            counters: Arc::new(FailureCounters::default()),
            refresh: Arc::new(Notify::new()),
            verify: scripted_check(
                vec![Err(VerificationError::Incomplete(
                    "CloudTrail LookupEvents unavailable".to_owned(),
                ))],
                Some(started_tx),
            ),
            on_success: move |at, ()| {
                let gate = Arc::clone(&gate_for_success);
                async move {
                    gate.write().await.mark_full_verified(region, at, &[]);
                }
            },
            send_fatal: move |_, _| {
                let _ = fatal_tx.send(FatalVerificationReason::FullDefinitive);
                async { false }
            },
            on_transient: || async {},
        }));
        tokio::task::yield_now().await;
        assert!(started_rx.try_recv().is_ok());
        assert!(!gate.read().await.region_is_fresh(region, Instant::now()));
        assert!(fatal_rx.try_recv().is_err());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn an_admitted_definitive_result_stops_the_tier() {
        let (task, _, mut fatal_rx, _, _) = start_tier(
            VerificationTier::Fast,
            short_settings(),
            vec![finding()],
            true,
        );
        tokio::task::yield_now().await;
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
    async fn a_pending_refresh_does_not_skip_the_full_tier_retry_delay() {
        let refresh = Arc::new(Notify::new());
        let calls = Arc::new(AtomicU32::new(0));
        let call_counter = Arc::clone(&calls);
        let (started_tx, mut started_rx) = mpsc::unbounded_channel();
        let verify = move || {
            let ordinal = call_counter.fetch_add(1, Ordering::Relaxed);
            let started_tx = started_tx.clone();
            async move {
                let _ = started_tx.send(Instant::now());
                if ordinal == 0 {
                    Err::<(), anyhow::Error>(
                        VerificationError::Incomplete("CloudTrail throttled".to_owned()).into(),
                    )
                } else {
                    std::future::pending::<anyhow::Result<()>>().await
                }
            }
        };
        let notify_during_check = Arc::clone(&refresh);
        let task = tokio::spawn(run_verification_tier_with(VerificationTierTask {
            tier: VerificationTier::Full,
            region: "us-east-1".to_owned(),
            settings: short_settings(),
            counters: Arc::new(FailureCounters::default()),
            refresh,
            verify,
            on_success: |_, ()| async {},
            send_fatal: |_, _| async { false },
            on_transient: move || {
                notify_during_check.notify_one();
                async {}
            },
        }));
        tokio::task::yield_now().await;
        let first = started_rx.try_recv().expect("initial sweep");
        advance(Duration::from_millis(999)).await;
        assert!(started_rx.try_recv().is_err());
        advance(Duration::from_millis(1)).await;
        let retry = started_rx.try_recv().expect("sweep retries after backoff");
        assert!(retry.duration_since(first) >= Duration::from_secs(1));
        task.abort();
    }

    #[test]
    fn successful_fast_checks_do_not_clear_full_failure_counts() {
        let counters = FailureCounters::default();
        assert_eq!(counters.increment(VerificationTier::Full), 1);
        assert_eq!(counters.increment(VerificationTier::Full), 2);
        assert_eq!(counters.increment(VerificationTier::Fast), 1);
        counters.record_success(VerificationTier::Fast);
        assert_eq!(counters.values(), (0, 2));
    }

    #[tokio::test]
    async fn history_calls_for_different_regions_do_not_overlap() {
        let history_lock = Arc::new(TokioMutex::new(()));
        let active = Arc::new(AtomicU32::new(0));
        let maximum = Arc::new(AtomicU32::new(0));
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let lock = Arc::clone(&history_lock);
            let active = Arc::clone(&active);
            let maximum = Arc::clone(&maximum);
            tasks.push(tokio::spawn(async move {
                let _guard = lock.lock().await;
                let count = active.fetch_add(1, Ordering::Relaxed) + 1;
                maximum.fetch_max(count, Ordering::Relaxed);
                tokio::task::yield_now().await;
                active.fetch_sub(1, Ordering::Relaxed);
            }));
        }
        for task in tasks {
            task.await.expect("serialized history task");
        }
        assert_eq!(maximum.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn region_input_changes_refresh_both_tiers_and_removed_regions_abort() {
        let mut active = BTreeMap::<String, ActiveRegionTask>::new();
        let started = Arc::new(StdMutex::new(Vec::new()));
        let started_for_start = Arc::clone(&started);
        let mut start = |region: String, inputs: RegionVerificationInputs, fast, full| {
            started_for_start
                .lock()
                .expect("task capture lock")
                .push((region, inputs, fast, full));
            tokio::spawn(std::future::pending::<()>())
        };
        let first_inputs = region_inputs(&["selector-a"], &["none"]);
        reconcile_region_task_handles(
            &mut active,
            BTreeMap::from([("us-east-1".to_owned(), first_inputs.clone())]),
            &mut start,
        );
        assert_eq!(active.len(), 1);
        let (region, inputs, fast, full) = started
            .lock()
            .expect("task capture lock")
            .pop()
            .expect("task started");
        assert_eq!(region, "us-east-1");
        assert_eq!(inputs, first_inputs);
        let next_inputs = region_inputs(&["selector-a", "selector-b"], &["none"]);
        reconcile_region_task_handles(
            &mut active,
            BTreeMap::from([("us-east-1".to_owned(), next_inputs.clone())]),
            &mut start,
        );
        assert!(fast.notified().now_or_never().is_some());
        assert!(full.notified().now_or_never().is_some());
        let old_task = active
            .get("us-east-1")
            .expect("task tracked")
            .task
            .abort_handle();
        let added_inputs = region_inputs(&["selector-c"], &["aws_review"]);
        reconcile_region_task_handles(
            &mut active,
            BTreeMap::from([("us-east-2".to_owned(), added_inputs)]),
            &mut start,
        );
        tokio::task::yield_now().await;
        assert!(old_task.is_finished());
        for task in active.into_values() {
            task.task.abort();
        }
    }

    fn region_inputs(selectors: &[&str], retention_modes: &[&str]) -> RegionVerificationInputs {
        RegionVerificationInputs {
            selectors: selectors.iter().map(|value| (*value).to_owned()).collect(),
            selector_verify_regions: selectors
                .iter()
                .map(|selector| ((*selector).to_owned(), vec![vec!["us-east-1".to_owned()]]))
                .collect(),
            retention_modes: retention_modes
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
        }
    }
}
