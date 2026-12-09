use std::future::Future;
use std::time::Duration;

use crate::AzureVerifiedTarget;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::arm::{bounded_retry_backoff, AzureHttpStatusError, AzureVerifier};
use crate::config::{AzureVerifyConfig, PeriodicAzureVerifySettings};
use crate::error::{classify_verification_error, VerificationFailureKind};

/// One configured Azure account plus independent consecutive-transient-failure
/// counts for its periodic operations. The counters are per target and per
/// operation on purpose: a healthy deployment poll must not clear a capture
/// audit's failures, so each operation retains its own recovery state.
struct TargetState {
    config: AzureVerifyConfig,
    capture_failures: u32,
    fast_capture_failures: u32,
    deployment_failures: u32,
}

impl TargetState {
    fn new(config: AzureVerifyConfig) -> Self {
        Self {
            config,
            capture_failures: 0,
            fast_capture_failures: 0,
            deployment_failures: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum VerificationOperation {
    CaptureAudit,
    FastCaptureSettings,
    DeploymentBinding,
}

impl VerificationOperation {
    fn label(self) -> &'static str {
        match self {
            Self::CaptureAudit => "owner-capture verification",
            Self::FastCaptureSettings => "capture settings verification",
            Self::DeploymentBinding => "deployment binding verification",
        }
    }
}

/// A deployment binding must be successfully reverified within two poll
/// intervals of boot or the previous successful verification. The data plane
/// must stop rather than serving on an unverified deployment.
const DEPLOYMENT_STALE_INTERVALS: u32 = 2;

fn subscribe_to_direct_capture_updates(target: &AzureVerifiedTarget) -> watch::Receiver<Instant> {
    target.fast_capture_verified_at.subscribe()
}

pub(crate) async fn run_periodic_azure_verification(
    targets: Vec<AzureVerifiedTarget>,
    settings: PeriodicAzureVerifySettings,
    fatal_shutdown: oneshot::Sender<String>,
) {
    // Built once and reused for the lifetime of the loop: a fresh client per
    // cycle would discard the connection pool every interval, forever.
    let verifier = match AzureVerifier::new() {
        Ok(verifier) => verifier,
        Err(err) => {
            let _ = fatal_shutdown.send(format!("build Azure verification HTTP client: {err:#}"));
            return;
        }
    };

    run_periodic_azure_verification_with_verifier(verifier, targets, settings, fatal_shutdown)
        .await;
}

async fn run_periodic_azure_verification_with_verifier(
    verifier: AzureVerifier,
    targets: Vec<AzureVerifiedTarget>,
    settings: PeriodicAzureVerifySettings,
    fatal_shutdown: oneshot::Sender<String>,
) {
    if targets.is_empty() {
        return;
    }
    let verifier = verifier.with_change_history_window(settings.change_history_window());

    let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
    let mut tasks = Vec::with_capacity(targets.len().saturating_mul(3));
    for target in targets {
        let direct_capture_update_rx = subscribe_to_direct_capture_updates(&target);
        let config = target.config;
        let capture_tx = failure_tx.clone();
        let capture_verifier = verifier.clone();
        let capture_settings = settings;
        let capture_verified_at = target.capture_verified_at;
        let fast_capture_verified_at = target.fast_capture_verified_at;
        let full_sweep_fast_capture_verified_at = fast_capture_verified_at.clone();
        let deployment_config = config.clone();
        let capture_config = config.clone();
        let fast_capture_tx = failure_tx.clone();
        let fast_capture_verifier = verifier.clone();
        let fast_capture_settings = settings;
        tasks.push(tokio::spawn(async move {
            run_capture_audit_loop(
                capture_verifier,
                config,
                capture_verified_at,
                full_sweep_fast_capture_verified_at,
                capture_settings,
                capture_tx,
            )
            .await;
        }));

        tasks.push(tokio::spawn(async move {
            run_capture_settings_loop(
                fast_capture_verifier,
                capture_config,
                fast_capture_verified_at,
                direct_capture_update_rx,
                fast_capture_settings,
                fast_capture_tx,
            )
            .await;
        }));

        let deployment_tx = failure_tx.clone();
        let deployment_verifier = verifier.clone();
        let deployment_settings = settings;
        tasks.push(tokio::spawn(async move {
            run_deployment_binding_loop(
                deployment_verifier,
                deployment_config,
                target.binding_verified_at,
                deployment_settings,
                deployment_tx,
            )
            .await;
        }));
    }
    drop(failure_tx);

    if let Some(reason) = failure_rx.recv().await {
        for task in tasks {
            task.abort();
        }
        let _ = fatal_shutdown.send(reason);
    }
}

pub(super) async fn run_capture_audit_loop(
    verifier: AzureVerifier,
    config: AzureVerifyConfig,
    capture_verified_at: watch::Sender<Instant>,
    fast_capture_verified_at: watch::Sender<Instant>,
    settings: PeriodicAzureVerifySettings,
    failure_tx: mpsc::UnboundedSender<String>,
) {
    let verify = move |config: AzureVerifyConfig| {
        let verifier = verifier.clone();
        async move {
            verifier
                .verify_target_with_evidence_timestamps(&config)
                .await
        }
    };
    run_capture_audit_loop_with(
        config,
        capture_verified_at,
        fast_capture_verified_at,
        settings,
        failure_tx,
        verify,
    )
    .await;
}

async fn run_capture_audit_loop_with<F, Fut>(
    config: AzureVerifyConfig,
    capture_verified_at: watch::Sender<Instant>,
    fast_capture_verified_at: watch::Sender<Instant>,
    settings: PeriodicAzureVerifySettings,
    failure_tx: mpsc::UnboundedSender<String>,
    mut verify: F,
) where
    F: FnMut(AzureVerifyConfig) -> Fut,
    Fut: Future<Output = anyhow::Result<crate::VerificationTimestamps>>,
{
    let mut state = TargetState::new(config);
    let freshness_window = settings.capture_freshness_window();
    let mut stale_deadline = *capture_verified_at.borrow() + freshness_window;
    let mut interval = tokio::time::interval_at(
        *capture_verified_at.borrow() + settings.interval,
        settings.interval,
    );
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut retry_after_transient_failure = None;

    loop {
        let scheduled_sweep = if let Some(delay) = retry_after_transient_failure.take() {
            tokio::time::timeout_at(stale_deadline, tokio::time::sleep(delay)).await
        } else {
            tokio::time::timeout_at(stale_deadline, interval.tick())
                .await
                .map(|_| ())
        };
        if Instant::now() >= stale_deadline || scheduled_sweep.is_err() {
            let _ = failure_tx.send(capture_stale_failure_message(settings));
            return;
        }
        let (result, successful_timestamps) =
            match tokio::time::timeout_at(stale_deadline, verify(state.config.clone())).await {
                Err(_) => {
                    let _ = failure_tx.send(capture_stale_failure_message(settings));
                    return;
                }
                Ok(Ok(timestamps)) => (Ok(()), Some(timestamps)),
                Ok(Err(err)) => (Err(err), None),
            };
        let transient_failure = result.as_ref().is_err_and(|err| {
            classify_verification_error(err) == VerificationFailureKind::Transient
        });
        let retry_delay = result
            .as_ref()
            .err()
            .map(|err| retry_delay_for_error(err, state.capture_failures.saturating_add(1)));
        if let Some(reason) = record_result(
            &mut state,
            result,
            VerificationOperation::CaptureAudit,
            settings.transient_failure_limit,
        ) {
            let _ = failure_tx.send(reason);
            return;
        }
        if let Some(timestamps) = successful_timestamps {
            capture_verified_at.send_replace(timestamps.capture);
            crate::publish_fast_capture_observation(
                &fast_capture_verified_at,
                timestamps.direct_capture,
            );
            stale_deadline = timestamps.capture + freshness_window;
            interval.reset_at(timestamps.capture + settings.interval);
        } else if transient_failure {
            retry_after_transient_failure = retry_delay;
        }
    }
}

fn adopt_direct_capture_observation(
    state: &mut TargetState,
    direct_capture_updates: &mut watch::Receiver<Instant>,
    settings: PeriodicAzureVerifySettings,
    freshness_window: Duration,
    stale_deadline: &mut Instant,
    interval: &mut tokio::time::Interval,
) {
    let latest_observation = *direct_capture_updates.borrow_and_update();
    let _ = record_result(
        state,
        Ok(()),
        VerificationOperation::FastCaptureSettings,
        settings.transient_failure_limit,
    );
    *stale_deadline = latest_observation + freshness_window;
    interval.reset_at(latest_observation + settings.fast_capture_interval);
}

fn adopt_published_fast_observation(
    fast_capture_verified_at: &watch::Sender<Instant>,
    settings: PeriodicAzureVerifySettings,
    freshness_window: Duration,
    stale_deadline: &mut Instant,
    interval: &mut tokio::time::Interval,
) -> bool {
    let latest_observation = *fast_capture_verified_at.borrow();
    let latest_deadline = latest_observation + freshness_window;
    if latest_deadline <= *stale_deadline || Instant::now() >= latest_deadline {
        return false;
    }
    *stale_deadline = latest_deadline;
    interval.reset_at(latest_observation + settings.fast_capture_interval);
    true
}

pub(super) async fn run_capture_settings_loop(
    verifier: AzureVerifier,
    config: AzureVerifyConfig,
    fast_capture_verified_at: watch::Sender<Instant>,
    direct_capture_updates: watch::Receiver<Instant>,
    settings: PeriodicAzureVerifySettings,
    failure_tx: mpsc::UnboundedSender<String>,
) {
    let verify = move |config: AzureVerifyConfig| {
        let verifier = verifier.clone();
        async move { verifier.verify_capture_settings(&config).await }
    };
    run_capture_settings_loop_with(
        config,
        fast_capture_verified_at,
        direct_capture_updates,
        settings,
        failure_tx,
        verify,
    )
    .await;
}

#[expect(
    clippy::too_many_lines,
    reason = "the capture tier shares retry scheduling, evidence freshness, and full-sweep updates"
)]
async fn run_capture_settings_loop_with<F, Fut>(
    config: AzureVerifyConfig,
    fast_capture_verified_at: watch::Sender<Instant>,
    mut direct_capture_updates: watch::Receiver<Instant>,
    settings: PeriodicAzureVerifySettings,
    failure_tx: mpsc::UnboundedSender<String>,
    mut verify: F,
) where
    F: FnMut(AzureVerifyConfig) -> Fut,
    Fut: Future<Output = anyhow::Result<Instant>>,
{
    let mut state = TargetState::new(config);
    let freshness_window = settings.fast_capture_freshness_window();
    let last_success = *fast_capture_verified_at.borrow();
    let mut stale_deadline = last_success + freshness_window;
    let mut interval = tokio::time::interval_at(
        last_success + settings.fast_capture_interval,
        settings.fast_capture_interval,
    );
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut retry_after_transient_failure = None;
    let mut direct_updates_open = true;

    loop {
        let scheduled_poll = if let Some(delay) = retry_after_transient_failure {
            if direct_updates_open {
                tokio::select! {
                    biased;
                    changed = direct_capture_updates.changed() => {
                        if changed.is_err() {
                            direct_updates_open = false;
                        } else {
                            adopt_direct_capture_observation(
                                &mut state,
                                &mut direct_capture_updates,
                                settings,
                                freshness_window,
                                &mut stale_deadline,
                                &mut interval,
                            );
                            retry_after_transient_failure = None;
                        }
                        continue;
                    }
                    result = tokio::time::timeout_at(stale_deadline, tokio::time::sleep(delay)) => result
                }
            } else {
                tokio::time::timeout_at(stale_deadline, tokio::time::sleep(delay)).await
            }
        } else if direct_updates_open {
            tokio::select! {
                biased;
                changed = direct_capture_updates.changed() => {
                    if changed.is_err() {
                        direct_updates_open = false;
                    } else {
                        adopt_direct_capture_observation(
                            &mut state,
                            &mut direct_capture_updates,
                            settings,
                            freshness_window,
                            &mut stale_deadline,
                            &mut interval,
                        );
                    }
                    continue;
                }
                result = tokio::time::timeout_at(stale_deadline, interval.tick()) => {
                    result.map(|_tick| ())
                }
            }
        } else {
            tokio::time::timeout_at(stale_deadline, interval.tick())
                .await
                .map(|_tick| ())
        };

        if Instant::now() >= stale_deadline || scheduled_poll.is_err() {
            if adopt_published_fast_observation(
                &fast_capture_verified_at,
                settings,
                freshness_window,
                &mut stale_deadline,
                &mut interval,
            ) {
                retry_after_transient_failure = None;
                continue;
            }
            let _ = failure_tx.send(fast_capture_stale_failure_message(settings));
            return;
        }
        retry_after_transient_failure = None;

        let verification_config = state.config.clone();
        let verification = verify(verification_config);
        tokio::pin!(verification);
        let result = 'verification: loop {
            tokio::select! {
                biased;
                changed = direct_capture_updates.changed(), if direct_updates_open => {
                    if changed.is_err() {
                        direct_updates_open = false;
                    } else {
                        adopt_direct_capture_observation(
                            &mut state,
                            &mut direct_capture_updates,
                            settings,
                            freshness_window,
                            &mut stale_deadline,
                            &mut interval,
                        );
                        retry_after_transient_failure = None;
                    }
                }
                result = &mut verification => break 'verification result,
                () = tokio::time::sleep_until(stale_deadline) => {
                    if !adopt_published_fast_observation(
                        &fast_capture_verified_at,
                        settings,
                        freshness_window,
                        &mut stale_deadline,
                        &mut interval,
                    ) {
                        let _ = failure_tx.send(fast_capture_stale_failure_message(settings));
                        return;
                    }
                }
            }
        };
        let transient_failure = result.as_ref().is_err_and(|err| {
            classify_verification_error(err) == VerificationFailureKind::Transient
        });
        let successful_at = result.as_ref().ok().copied();
        let retry_delay = result
            .as_ref()
            .err()
            .map(|err| retry_delay_for_error(err, state.fast_capture_failures.saturating_add(1)));
        let result = result.map(|_| ());
        if let Some(reason) = record_result(
            &mut state,
            result,
            VerificationOperation::FastCaptureSettings,
            settings.transient_failure_limit,
        ) {
            let _ = failure_tx.send(reason);
            return;
        }
        if Instant::now() >= stale_deadline
            && !adopt_published_fast_observation(
                &fast_capture_verified_at,
                settings,
                freshness_window,
                &mut stale_deadline,
                &mut interval,
            )
        {
            let _ = failure_tx.send(fast_capture_stale_failure_message(settings));
            return;
        }
        if transient_failure {
            retry_after_transient_failure = retry_delay;
        } else if let Some(verified_at) = successful_at {
            let latest_observation =
                crate::publish_fast_capture_observation(&fast_capture_verified_at, verified_at);
            stale_deadline = latest_observation + freshness_window;
            interval.reset_at(latest_observation + settings.fast_capture_interval);
        }
    }
}

async fn run_deployment_binding_loop(
    verifier: AzureVerifier,
    config: AzureVerifyConfig,
    binding_verified_at: watch::Sender<Instant>,
    settings: PeriodicAzureVerifySettings,
    failure_tx: mpsc::UnboundedSender<String>,
) {
    let mut state = TargetState::new(config);
    let mut interval = tokio::time::interval_at(
        *binding_verified_at.borrow() + settings.deployment_interval,
        settings.deployment_interval,
    );
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let cycle_timeout = settings
        .deployment_interval
        .checked_mul(DEPLOYMENT_STALE_INTERVALS)
        .unwrap_or(Duration::MAX);
    // The boot gate verified this target before this loop was spawned. Keep
    // the target's staleness deadline anchored to that successful verification
    // rather than starting a fresh timeout for every poll attempt.
    let mut stale_deadline = *binding_verified_at.borrow() + cycle_timeout;
    let mut retry_after_transient_failure = None;

    loop {
        let scheduled_poll = if let Some(delay) = retry_after_transient_failure.take() {
            tokio::time::timeout_at(stale_deadline, tokio::time::sleep(delay)).await
        } else {
            tokio::time::timeout_at(stale_deadline, interval.tick())
                .await
                .map(|_| ())
        };
        if Instant::now() >= stale_deadline || scheduled_poll.is_err() {
            let _ = failure_tx.send(stale_failure_message());
            return;
        }

        let result = match tokio::time::timeout_at(
            stale_deadline,
            tokio::time::timeout(
                cycle_timeout,
                verifier.verify_deployment_bindings(&state.config),
            ),
        )
        .await
        {
            Err(_) => Err(stale_failure()),
            Ok(Err(_)) if tokio::time::Instant::now() >= stale_deadline => {
                Err(stale_failure())
            }
            Ok(Err(_)) => Err(anyhow::anyhow!(
                "deployment binding verification exceeded its {DEPLOYMENT_STALE_INTERVALS}-interval cycle timeout"
            )),
            Ok(Ok(result)) => result,
        };
        let transient_failure = result.as_ref().is_err_and(|err| {
            classify_verification_error(err) == VerificationFailureKind::Transient
        });
        let successful = result.is_ok();
        let retry_delay = result
            .as_ref()
            .err()
            .map(|err| retry_delay_for_error(err, state.deployment_failures.saturating_add(1)));
        if let Some(reason) = record_result(
            &mut state,
            result,
            VerificationOperation::DeploymentBinding,
            settings.transient_failure_limit,
        ) {
            let _ = failure_tx.send(reason);
            return;
        }
        if successful {
            let verified_at = Instant::now();
            binding_verified_at.send_replace(verified_at);
            stale_deadline = verified_at + cycle_timeout;
            interval.reset_at(verified_at + settings.deployment_interval);
        } else if transient_failure {
            retry_after_transient_failure = retry_delay;
        }
    }
}

fn retry_delay_for_error(error: &anyhow::Error, consecutive_failures: u32) -> Duration {
    for cause in error.chain() {
        if let Some(status_error) = cause.downcast_ref::<AzureHttpStatusError>() {
            return status_error
                .retry_delay()
                .unwrap_or_else(|| bounded_retry_backoff(consecutive_failures));
        }
    }
    bounded_retry_backoff(consecutive_failures)
}

fn stale_failure() -> anyhow::Error {
    anyhow::anyhow!(stale_failure_message())
}

fn stale_failure_message() -> String {
    format!(
        "deployment binding verification became stale after {DEPLOYMENT_STALE_INTERVALS} deployment intervals without a successful verification"
    )
}

fn capture_stale_failure_message(settings: PeriodicAzureVerifySettings) -> String {
    format!(
        "owner-capture verification became stale after {} seconds without a successful full sweep",
        settings.capture_freshness_window().as_secs(),
    )
}

fn fast_capture_stale_failure_message(settings: PeriodicAzureVerifySettings) -> String {
    format!(
        "capture settings verification became stale after {} seconds without a successful verification",
        settings.fast_capture_freshness_window().as_secs(),
    )
}

fn record_result(
    state: &mut TargetState,
    result: anyhow::Result<()>,
    operation: VerificationOperation,
    transient_failure_warning_threshold: u32,
) -> Option<String> {
    let provider = state.config.provider.label();
    let operation_label = operation.label();
    match result {
        Ok(()) => {
            let transient_failures = match operation {
                VerificationOperation::CaptureAudit => &mut state.capture_failures,
                VerificationOperation::FastCaptureSettings => &mut state.fast_capture_failures,
                VerificationOperation::DeploymentBinding => &mut state.deployment_failures,
            };
            if *transient_failures > 0 {
                tracing::info!(
                    provider,
                    operation = operation_label,
                    recovered_after = *transient_failures,
                    "periodic Azure verification recovered",
                );
                *transient_failures = 0;
            }
            None
        }
        Err(err) => match classify_verification_error(&err) {
            VerificationFailureKind::Definitive => {
                tracing::error!(
                    provider,
                    operation = operation_label,
                    error = %err,
                    "periodic Azure verification failed definitively",
                );
                Some(format!(
                    "definitive {provider} {operation_label} failure: {err:#}"
                ))
            }
            VerificationFailureKind::Transient => {
                let transient_failures = match operation {
                    VerificationOperation::CaptureAudit => &mut state.capture_failures,
                    VerificationOperation::FastCaptureSettings => &mut state.fast_capture_failures,
                    VerificationOperation::DeploymentBinding => &mut state.deployment_failures,
                };
                *transient_failures = transient_failures.saturating_add(1);
                if *transient_failures >= transient_failure_warning_threshold {
                    tracing::warn!(
                        provider,
                        operation = operation_label,
                        error = %err,
                        transient_failures = *transient_failures,
                        transient_failure_warning_threshold,
                        "periodic Azure verification reached its transient warning threshold; it will continue until the evidence staleness deadline",
                    );
                } else {
                    tracing::warn!(
                        provider,
                        operation = operation_label,
                        error = %err,
                        transient_failures = *transient_failures,
                        transient_failure_warning_threshold,
                        "periodic Azure verification hit a transient error",
                    );
                }
                None
            }
        },
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests intentionally fail hard on malformed fixtures"
)]
mod tests {
    use super::*;
    use crate::arm::{ArmRequestClass, ArmScope, AzureHttpStatusError};
    use crate::config::AzureProvider;
    use crate::endpoint::parse_azure_endpoint;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use wiremock::{
        matchers::{method, path, path_regex},
        Mock, MockServer, ResponseTemplate,
    };

    fn throttled() -> anyhow::Error {
        anyhow::Error::new(AzureHttpStatusError {
            label: "test",
            status: reqwest::StatusCode::TOO_MANY_REQUESTS,
            body: "throttled".to_owned(),
            retry_after: None,
            retry_delay: None,
        })
    }

    fn throttled_after(delay: Duration) -> anyhow::Error {
        anyhow::Error::new(AzureHttpStatusError {
            label: "test",
            status: reqwest::StatusCode::TOO_MANY_REQUESTS,
            body: "throttled".to_owned(),
            retry_after: Some(delay),
            retry_delay: None,
        })
    }

    fn state() -> TargetState {
        TargetState {
            config: AzureVerifyConfig {
                provider: AzureProvider::Foundry,
                endpoint: "https://acct.services.ai.azure.com".to_owned(),
                tenant_id: "tenant".to_owned(),
                subscription_id: "subscription".to_owned(),
                resource_group: "resource-group".to_owned(),
                client_id: "client".to_owned(),
                client_secret: "secret".to_owned(),
            },
            capture_failures: 0,
            fast_capture_failures: 0,
            deployment_failures: 0,
        }
    }

    fn test_client_without_idle_timeout() -> reqwest::Client {
        reqwest::Client::builder()
            .pool_idle_timeout(None)
            .build()
            .expect("test client builds without idle timers")
    }

    struct CaptureTierRequestCounts {
        account: Arc<AtomicUsize>,
        diagnostics: Arc<AtomicUsize>,
        throttled_diagnostics: Arc<AtomicUsize>,
        projects: Arc<AtomicUsize>,
        projects_request_at: Arc<Mutex<Option<Instant>>>,
        project_delay_ms: Arc<AtomicU64>,
        history: Arc<AtomicUsize>,
        attach_diagnostic_setting: Arc<std::sync::atomic::AtomicBool>,
        throttle_diagnostics: Arc<std::sync::atomic::AtomicBool>,
        diagnostic_retry_after_secs: Arc<AtomicU64>,
        throttle_connections: Arc<std::sync::atomic::AtomicBool>,
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the fixture mounts every ARM endpoint needed by both capture tiers"
    )]
    async fn mount_capture_tier_mocks(server: &MockServer) -> CaptureTierRequestCounts {
        let base = "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct";
        let account = std::sync::Arc::new(AtomicUsize::new(0));
        let account_count = account.clone();
        Mock::given(method("GET"))
            .and(path(base))
            .respond_with(move |_: &wiremock::Request| {
                account_count.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": base,
                    "kind": "AIServices",
                    "properties": {
                        "customSubDomainName": "acct",
                        "endpoint": "https://acct.services.ai.azure.com/",
                        "raiMonitorConfig": null,
                        "userOwnedStorage": []
                    }
                }))
            })
            .mount(server)
            .await;

        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "token",
                "expires_in": 3600
            })))
            .mount(server)
            .await;

        let diagnostics = std::sync::Arc::new(AtomicUsize::new(0));
        let diagnostic_count = diagnostics.clone();
        let throttled_diagnostics = std::sync::Arc::new(AtomicUsize::new(0));
        let throttled_diagnostic_count = throttled_diagnostics.clone();
        let attach_diagnostic_setting =
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let attach_setting = attach_diagnostic_setting.clone();
        let throttle_diagnostics = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let throttle_diagnostic = throttle_diagnostics.clone();
        let diagnostic_retry_after_secs = std::sync::Arc::new(AtomicU64::new(60));
        let diagnostic_retry_after = diagnostic_retry_after_secs.clone();
        Mock::given(method("GET"))
            .and(path(format!(
                "{base}/providers/Microsoft.Insights/diagnosticSettings"
            )))
            .respond_with(move |_: &wiremock::Request| {
                diagnostic_count.fetch_add(1, Ordering::SeqCst);
                if throttle_diagnostic.load(Ordering::SeqCst) {
                    throttled_diagnostic_count.fetch_add(1, Ordering::SeqCst);
                    return ResponseTemplate::new(429)
                        .insert_header(
                            "Retry-After",
                            diagnostic_retry_after.load(Ordering::SeqCst).to_string(),
                        )
                        .set_body_string("Too Many Requests");
                }
                let body = if attach_setting.load(Ordering::SeqCst) {
                    serde_json::json!({"value": [{
                        "name": "telemetry",
                        "properties": {"logs": [{
                            "category": "RequestResponse",
                            "enabled": false
                        }]}
                    }]})
                } else {
                    serde_json::json!({"value": []})
                };
                ResponseTemplate::new(200).set_body_json(body)
            })
            .mount(server)
            .await;

        let projects = std::sync::Arc::new(AtomicUsize::new(0));
        let project_count = projects.clone();
        let projects_request_at = std::sync::Arc::new(Mutex::new(None));
        let project_request_at = projects_request_at.clone();
        let project_delay_ms = std::sync::Arc::new(AtomicU64::new(0));
        let project_delay = project_delay_ms.clone();
        Mock::given(method("GET"))
            .and(path(format!("{base}/projects")))
            .respond_with(move |_: &wiremock::Request| {
                project_count.fetch_add(1, Ordering::SeqCst);
                let mut request_at = project_request_at
                    .lock()
                    .expect("project request timestamp lock is not poisoned");
                request_at.get_or_insert_with(Instant::now);
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"value": []}))
                    .set_delay(std::time::Duration::from_millis(
                        project_delay.load(Ordering::SeqCst),
                    ))
            })
            .mount(server)
            .await;

        let throttle_connections = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        for collection in ["connections", "capabilityHosts", "deployments"] {
            let throttle = throttle_connections.clone();
            let is_connections = collection == "connections";
            Mock::given(method("GET"))
                .and(path(format!("{base}/{collection}")))
                .respond_with(move |_: &wiremock::Request| {
                    if is_connections && throttle.swap(false, Ordering::SeqCst) {
                        ResponseTemplate::new(429)
                            .insert_header("Retry-After", "60")
                            .set_body_string("Too Many Requests")
                    } else {
                        ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": []}))
                    }
                })
                .mount(server)
                .await;
        }

        let history = std::sync::Arc::new(AtomicUsize::new(0));
        let history_count = history.clone();
        Mock::given(method("GET"))
            .and(path_regex(
                r"^/subscriptions/[^/]+/providers/Microsoft\.Insights/eventtypes/management/values$",
            ))
            .respond_with(move |_: &wiremock::Request| {
                history_count.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": []}))
            })
            .mount(server)
            .await;

        CaptureTierRequestCounts {
            account,
            diagnostics,
            throttled_diagnostics,
            projects,
            projects_request_at,
            project_delay_ms,
            history,
            attach_diagnostic_setting,
            throttle_diagnostics,
            diagnostic_retry_after_secs,
            throttle_connections,
        }
    }

    async fn yield_until_count(counter: &AtomicUsize, expected: usize) {
        for _ in 0..1000 {
            if counter.load(Ordering::SeqCst) >= expected {
                return;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            counter.load(Ordering::SeqCst) >= expected,
            "request count did not reach {expected} after 1,000 task yields; observed {}",
            counter.load(Ordering::SeqCst)
        );
    }

    async fn wait_for_fast_observation(update_rx: &mut watch::Receiver<Instant>) {
        tokio::time::timeout(Duration::from_secs(1), update_rx.changed())
            .await
            .expect("the fast verification response must complete before advancing time")
            .expect("the fast observation sender remains open");
    }

    async fn yield_until_failure(failure_rx: &mut mpsc::UnboundedReceiver<String>) -> String {
        for _ in 0..1000 {
            match failure_rx.try_recv() {
                Ok(reason) => return reason,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return failure_rx
                        .recv()
                        .await
                        .expect("failure channel closed before a failure arrived");
                }
                Err(mpsc::error::TryRecvError::Empty) => tokio::task::yield_now().await,
            }
        }
        let failure = failure_rx.try_recv().ok();
        assert!(
            failure.is_some(),
            "no failure arrived after 1,000 task yields"
        );
        failure.expect("the preceding assertion checks for a received failure")
    }

    async fn yield_until_retry_deadline(
        verifier: &AzureVerifier,
        config: &AzureVerifyConfig,
        endpoint: &crate::endpoint::AzureEndpoint,
        request_class: ArmRequestClass,
        previous: Option<Instant>,
    ) -> Instant {
        for _ in 0..1000 {
            if let Some(deadline) = verifier
                .arm_retry_deadline(config, endpoint, request_class)
                .await
            {
                if previous.is_none_or(|previous| deadline > previous) {
                    return deadline;
                }
            }
            tokio::task::yield_now().await;
        }
        let deadline = verifier
            .arm_retry_deadline(config, endpoint, request_class)
            .await
            .filter(|deadline| previous.is_none_or(|previous| *deadline > previous));
        assert!(
            deadline.is_some(),
            "the ARM cooldown was not updated after 1,000 task yields"
        );
        deadline.expect("the preceding assertion checks for an updated cooldown")
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exercise full-sweep handoff while a controlled fast poll remains in flight"
    )]
    async fn fast_request_result_after_full_refresh(inject_finding: bool) -> Option<String> {
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(64),
            fast_capture_interval: Duration::from_secs(5),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let boot = Instant::now();
        // The twelfth fast poll succeeds at t=60, so its actual old deadline
        // is t=130 rather than the boot-anchored t=70 deadline.
        let stale_deadline =
            boot + Duration::from_secs(60) + settings.fast_capture_freshness_window();
        let (capture_tx, _) = watch::channel(boot);
        let (fast_tx, mut fast_updates) = watch::channel(boot);
        let mut capture_updates = capture_tx.subscribe();
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();

        let full_sweeps = Arc::new(AtomicUsize::new(0));
        let full_sweep_count = full_sweeps.clone();
        let (full_sweep_started_tx, full_sweep_started_rx) = oneshot::channel();
        let mut full_sweep_started_tx = Some(full_sweep_started_tx);
        let (finish_full_sweep_tx, finish_full_sweep_rx) = oneshot::channel();
        let mut finish_full_sweep_rx = Some(finish_full_sweep_rx);
        let verify_full_sweep = move |_config: AzureVerifyConfig| {
            let started = full_sweep_started_tx
                .take()
                .expect("the periodic test runs one full sweep");
            let finish = finish_full_sweep_rx
                .take()
                .expect("the periodic test releases one full sweep");
            let full_sweep_count = full_sweep_count.clone();
            async move {
                full_sweep_count.fetch_add(1, Ordering::SeqCst);
                let direct_capture = Instant::now();
                started
                    .send(direct_capture)
                    .expect("the test is waiting for the full sweep");
                finish.await.expect("the test releases the full sweep");
                Ok(crate::VerificationTimestamps {
                    binding: direct_capture,
                    capture: Instant::now(),
                    direct_capture,
                })
            }
        };
        let capture_task = tokio::spawn(run_capture_audit_loop_with(
            state().config.clone(),
            capture_tx,
            fast_tx.clone(),
            settings,
            failure_tx.clone(),
            verify_full_sweep,
        ));

        let fast_polls = Arc::new(AtomicUsize::new(0));
        let fast_poll_count = fast_polls.clone();
        let (blocked_fast_poll_tx, blocked_fast_poll_rx) = oneshot::channel();
        let mut blocked_fast_poll_tx = Some(blocked_fast_poll_tx);
        let (finish_fast_poll_tx, finish_fast_poll_rx) = oneshot::channel();
        let mut finish_fast_poll_rx = Some(finish_fast_poll_rx);
        let verify_fast_poll = move |_config: AzureVerifyConfig| {
            let poll = fast_poll_count.fetch_add(1, Ordering::SeqCst) + 1;
            let blocked_poll = if poll == 13 {
                Some((
                    blocked_fast_poll_tx
                        .take()
                        .expect("the thirteenth poll starts once"),
                    finish_fast_poll_rx
                        .take()
                        .expect("the thirteenth poll completes once"),
                ))
            } else {
                None
            };
            let finding = inject_finding && poll == 13;
            async move {
                if let Some((started, finish)) = blocked_poll {
                    started
                        .send(())
                        .expect("the test is waiting for the thirteenth poll");
                    finish.await.expect("the test releases the thirteenth poll");
                }
                if finding {
                    anyhow::bail!("a diagnostic setting is present");
                }
                Ok(Instant::now())
            }
        };
        let fast_task = tokio::spawn(run_capture_settings_loop_with(
            state().config,
            fast_tx.clone(),
            fast_tx.subscribe(),
            settings,
            failure_tx,
            verify_fast_poll,
        ));

        // Keep each fast poll distinct: at t=64 the full sweep begins, then
        // at t=65 its next poll is held beyond its old t=130 deadline.
        for expected in 1..=12 {
            tokio::time::advance(Duration::from_secs(5)).await;
            wait_for_fast_observation(&mut fast_updates).await;
            assert_eq!(fast_polls.load(Ordering::SeqCst), expected);
        }
        tokio::time::advance(Duration::from_secs(4)).await;
        let project_started_at = full_sweep_started_rx
            .await
            .expect("the full sweep starts at t=64");
        assert_eq!(full_sweeps.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        blocked_fast_poll_rx
            .await
            .expect("the thirteenth fast poll starts at t=65");
        assert_eq!(fast_polls.load(Ordering::SeqCst), 13);
        tokio::time::advance(Duration::from_secs(1)).await;
        finish_full_sweep_tx
            .send(())
            .expect("the full sweep remains in flight until t=66");
        capture_updates
            .changed()
            .await
            .expect("the full-sweep evidence sender remains open");
        wait_for_fast_observation(&mut fast_updates).await;
        capture_task.abort();
        assert!(
            Instant::now() < stale_deadline,
            "the full-sweep refresh must arrive before the original fast deadline"
        );
        assert!(
            project_started_at <= *fast_tx.borrow(),
            "the full-sweep fast evidence uses the direct observation"
        );
        assert!(*fast_tx.borrow() > boot);

        tokio::time::advance(stale_deadline.saturating_duration_since(Instant::now())).await;
        tokio::task::yield_now().await;
        assert!(
            failure_rx.try_recv().is_err(),
            "a refreshed full sweep must extend freshness while the direct request is in flight"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            Instant::now() > stale_deadline,
            "the held request must outlast the pending request's original t=130 deadline"
        );
        assert!(
            Instant::now() < project_started_at + settings.fast_capture_freshness_window(),
            "the held request must finish before the direct observation's t=134 deadline"
        );
        assert_eq!(
            *fast_tx.borrow(),
            project_started_at,
            "the fast consumer must use the direct observation, not full-sweep completion"
        );
        finish_fast_poll_tx
            .send(())
            .expect("the test releases the in-flight fast poll");
        let result = if inject_finding {
            Some(yield_until_failure(&mut failure_rx).await)
        } else {
            wait_for_fast_observation(&mut fast_updates).await;
            assert!(
                failure_rx.try_recv().is_err(),
                "a successful in-flight fast request must recover after a full-sweep refresh"
            );
            None
        };
        capture_task.abort();
        fast_task.abort();
        result
    }

    #[test]
    fn capture_settings_subscribes_to_direct_observations() {
        let boot = Instant::now();
        let target =
            crate::AzureVerifiedTarget::new_with_fast_capture(state().config, boot, boot, boot);
        let mut direct_updates = subscribe_to_direct_capture_updates(&target);

        let full_sweep_completion = boot + Duration::from_secs(10);
        target
            .capture_verified_at
            .send_replace(full_sweep_completion);
        assert!(!direct_updates
            .has_changed()
            .expect("the direct-evidence sender remains open"));

        let direct_observation = boot + Duration::from_secs(5);
        target
            .fast_capture_verified_at
            .send_replace(direct_observation);
        assert!(direct_updates
            .has_changed()
            .expect("the direct-evidence sender remains open"));
        assert_eq!(*direct_updates.borrow_and_update(), direct_observation);
    }

    #[tokio::test(start_paused = true)]
    async fn fast_request_completion_rechecks_a_full_sweep_update_after_the_old_deadline() {
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(64),
            fast_capture_interval: Duration::from_secs(5),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let boot = Instant::now();
        let old_stale_deadline = boot + settings.fast_capture_freshness_window();
        let (fast_tx, _) = watch::channel(boot);
        let mut fast_updates = fast_tx.subscribe();
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let (request_started_tx, request_started_rx) = oneshot::channel();
        let mut request_started_tx = Some(request_started_tx);
        let (finish_request_tx, finish_request_rx) = oneshot::channel();
        let mut finish_request_rx = Some(finish_request_rx);
        let full_sweep_fast_sender = fast_tx.clone();
        let poll_count = Arc::new(AtomicUsize::new(0));
        let poll_counter = poll_count.clone();
        let verify = move |_config: AzureVerifyConfig| {
            let poll = poll_counter.fetch_add(1, Ordering::SeqCst);
            let first_request = (poll == 0).then(|| {
                (
                    request_started_tx
                        .take()
                        .expect("the first fast request starts once"),
                    finish_request_rx
                        .take()
                        .expect("the first fast request is released once"),
                )
            });
            let full_sweep_fast_sender = full_sweep_fast_sender.clone();
            async move {
                if let Some((started, finish)) = first_request {
                    started
                        .send(())
                        .expect("the test is waiting for the first fast request");
                    finish
                        .await
                        .expect("the test releases the in-flight fast request");
                    // Model the full sweep publishing direct evidence in the
                    // completion poll, after changed() was checked while the
                    // fast request was still in flight.
                    crate::publish_fast_capture_observation(
                        &full_sweep_fast_sender,
                        Instant::now(),
                    );
                    Err(throttled())
                } else {
                    Ok(Instant::now())
                }
            }
        };
        let task = tokio::spawn(run_capture_settings_loop_with(
            state().config,
            fast_tx.clone(),
            fast_tx.subscribe(),
            settings,
            failure_tx,
            verify,
        ));

        tokio::time::advance(settings.fast_capture_interval).await;
        request_started_rx
            .await
            .expect("the first fast request starts before its stale deadline");
        let until_before_stale_deadline = old_stale_deadline
            .saturating_duration_since(Instant::now())
            .saturating_sub(Duration::from_nanos(1));
        tokio::time::advance(until_before_stale_deadline).await;
        finish_request_tx
            .send(())
            .expect("the test releases the in-flight fast request");
        tokio::time::advance(Duration::from_nanos(2)).await;
        assert!(
            Instant::now() > old_stale_deadline,
            "the in-flight fast request completes after its original stale deadline"
        );
        fast_updates
            .changed()
            .await
            .expect("the full sweep publishes a direct observation");
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }

        assert!(
            failure_rx.try_recv().is_err(),
            "fresh full-sweep evidence must prevent shutdown when the in-flight request completes beyond its old deadline"
        );
        assert!(!task.is_finished(), "fresh evidence keeps the loop alive");
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn an_in_flight_fast_request_uses_freshness_from_a_full_sweep() {
        assert!(
            fast_request_result_after_full_refresh(false)
                .await
                .is_none(),
            "the delayed fast request succeeds after the full refresh"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_definitive_fast_finding_survives_a_concurrent_full_refresh() {
        let reason = fast_request_result_after_full_refresh(true)
            .await
            .expect("a definitive diagnostic setting finding remains fatal");
        assert!(reason.contains("diagnostic setting"), "{reason}");
    }

    #[tokio::test]
    async fn a_slow_collection_429_does_not_delay_direct_capture_settings() {
        let server = MockServer::start().await;
        let requests = mount_capture_tier_mocks(&server).await;
        requests.throttle_connections.store(true, Ordering::SeqCst);
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let config = state().config;
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)
            .expect("test target endpoint parses");
        let mut connections = verifier.child_page_cursor(
            &config,
            &endpoint,
            ArmScope::Account,
            "connections",
            ArmRequestClass::Capture,
        );
        assert!(connections.next_page().await.is_err());
        let cooldown = verifier
            .arm_retry_deadline(&config, &endpoint, ArmRequestClass::Capture)
            .await
            .expect("the slow collection 429 installs its cooldown");
        assert!(cooldown > Instant::now());

        let direct = tokio::time::timeout(
            Duration::from_millis(250),
            verifier.verify_capture_settings(&config),
        )
        .await;
        assert!(
            matches!(direct, Ok(Ok(_))),
            "the slow collection cooldown must not hold the direct account checks"
        );
    }

    #[tokio::test]
    async fn a_direct_capture_429_does_not_delay_slow_collections() {
        let server = MockServer::start().await;
        let requests = mount_capture_tier_mocks(&server).await;
        requests.throttle_diagnostics.store(true, Ordering::SeqCst);
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let config = state().config;
        assert!(verifier.verify_capture_settings(&config).await.is_err());
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)
            .expect("test target endpoint parses");
        assert_eq!(
            verifier
                .arm_retry_deadline(&config, &endpoint, ArmRequestClass::Capture)
                .await,
            None,
            "a direct-settings 429 must leave the slow collection class clear"
        );

        let mut connections = verifier.child_page_cursor(
            &config,
            &endpoint,
            ArmScope::Account,
            "connections",
            ArmRequestClass::Capture,
        );
        let slow_read =
            tokio::time::timeout(Duration::from_millis(250), connections.next_page()).await;
        assert!(
            matches!(slow_read, Ok(Ok(Some(_)))),
            "the direct account-settings cooldown must not hold slow collections"
        );
    }

    #[tokio::test]
    async fn boot_refresh_handoff_uses_the_direct_capture_observation_time() {
        let server = MockServer::start().await;
        let requests = mount_capture_tier_mocks(&server).await;
        requests.project_delay_ms.store(100, Ordering::SeqCst);
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(10),
            fast_capture_interval: Duration::from_secs(5),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let config = state().config;
        let binding_verified_at = Instant::now();
        let capture_verified_at = binding_verified_at
            .checked_sub(settings.capture_freshness_window() + Duration::from_secs(1))
            .expect("the test runtime has elapsed time");
        let mut targets = vec![crate::AzureVerifiedTarget::new(
            config,
            binding_verified_at,
            capture_verified_at,
        )];
        crate::refresh_expired_bindings(&verifier, &mut targets, settings)
            .await
            .expect("the boot refresh re-runs the full sweep");
        let target = &targets[0];
        let projects_started_at = requests
            .projects_request_at
            .lock()
            .expect("project timestamp lock is not poisoned")
            .expect("the delayed project read was reached");

        assert!(
            *target.fast_capture_verified_at.borrow() <= projects_started_at,
            "boot must hand off the account and diagnostic observation, before slower collections finish"
        );
        assert!(
            *target.capture_verified_at.borrow() > projects_started_at,
            "the delayed project read must distinguish full-sweep completion from direct observation"
        );
    }

    #[tokio::test]
    async fn initial_boot_handoff_keeps_full_and_direct_observations_separate() {
        let server = MockServer::start().await;
        let requests = mount_capture_tier_mocks(&server).await;
        requests.project_delay_ms.store(100, Ordering::SeqCst);
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let config = state().config;
        let timestamps = verifier
            .verify_target_with_evidence_timestamps(&config)
            .await
            .expect("the boot gate succeeds");
        let target = crate::AzureVerifiedTarget::new_with_fast_capture(
            config,
            timestamps.binding,
            timestamps.direct_capture,
            timestamps.capture,
        );
        let projects_started_at = requests
            .projects_request_at
            .lock()
            .expect("project timestamp lock is not poisoned")
            .expect("the delayed project read was reached");

        assert!(
            *target.fast_capture_verified_at.borrow() <= projects_started_at,
            "the boot handoff uses the completed direct checks, not full-sweep completion"
        );
        assert!(*target.capture_verified_at.borrow() > projects_started_at);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_sweep_publishes_direct_observation_time_to_fast_evidence() {
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(120),
            fast_capture_interval: Duration::from_secs(5),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let boot = Instant::now();
        let target = crate::AzureVerifiedTarget::new(state().config.clone(), boot, boot);
        let readiness = crate::AzureBindingReadiness {
            targets: vec![target.clone()],
            // Keep the binding observation fresh so this test isolates the two
            // capture evidence windows produced by the full-sweep loop.
            binding_window: settings.capture_freshness_window(),
            fast_capture_window: settings.fast_capture_freshness_window(),
            capture_window: settings.capture_freshness_window(),
        };
        let mut capture_updates = target.capture_verified_at.subscribe();
        let history_reads = Arc::new(AtomicUsize::new(0));
        let history_read_count = history_reads.clone();
        let (project_started_tx, project_started_rx) = oneshot::channel();
        let (finish_sweep_tx, finish_sweep_rx) = oneshot::channel();
        let mut project_started_tx = Some(project_started_tx);
        let mut finish_sweep_rx = Some(finish_sweep_rx);
        let verify = move |_config: AzureVerifyConfig| {
            let project_started = project_started_tx
                .take()
                .expect("the periodic test runs one full sweep");
            let finish = finish_sweep_rx
                .take()
                .expect("the periodic test releases one full sweep");
            let history_read_count = history_read_count.clone();
            async move {
                let direct_capture = Instant::now();
                project_started
                    .send(direct_capture)
                    .expect("the test is waiting for the project read");
                history_read_count.fetch_add(1, Ordering::SeqCst);
                finish.await.expect("the test releases the delayed sweep");
                Ok(crate::VerificationTimestamps {
                    binding: direct_capture,
                    capture: Instant::now(),
                    direct_capture,
                })
            }
        };
        let task = tokio::spawn(run_capture_audit_loop_with(
            target.config.clone(),
            target.capture_verified_at.clone(),
            target.fast_capture_verified_at.clone(),
            settings,
            mpsc::unbounded_channel().0,
            verify,
        ));

        tokio::time::advance(settings.fast_capture_freshness_window()).await;
        let projects_started_at = project_started_rx
            .await
            .expect("the full sweep reaches its delayed project read");
        assert!(
            !readiness.is_fresh(),
            "fast evidence expires before the next full sweep"
        );
        tokio::time::advance(Duration::from_millis(100)).await;
        finish_sweep_tx
            .send(())
            .expect("the test releases the delayed full sweep");
        capture_updates
            .changed()
            .await
            .expect("the full sweep publishes after the delayed collection");
        let full_sweep_at = *capture_updates.borrow();
        let fast_observation_at = *target.fast_capture_verified_at.borrow();

        assert!(
            fast_observation_at <= projects_started_at,
            "fast evidence must be anchored to the completed account and diagnostic reads"
        );
        assert!(
            full_sweep_at > projects_started_at,
            "the later project read must finish after the direct account checks"
        );
        assert!(
            readiness.is_fresh(),
            "the producer refreshes both evidence tiers"
        );
        assert_eq!(history_reads.load(Ordering::SeqCst), 1);
        task.abort();
    }

    #[tokio::test]
    async fn a_full_sweep_never_moves_fast_evidence_backwards() {
        let server = MockServer::start().await;
        let requests = mount_capture_tier_mocks(&server).await;
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_millis(10),
            fast_capture_interval: Duration::from_secs(15),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let boot = Instant::now();
        let newer_fast_observation = boot + Duration::from_secs(1);
        let (capture_tx, _) = watch::channel(boot);
        let (fast_tx, _) = watch::channel(newer_fast_observation);
        let mut capture_updates = capture_tx.subscribe();
        let task = tokio::spawn(run_capture_audit_loop(
            verifier,
            state().config,
            capture_tx,
            fast_tx.clone(),
            settings,
            mpsc::unbounded_channel().0,
        ));

        tokio::time::timeout(Duration::from_secs(5), capture_updates.changed())
            .await
            .expect("the full sweep completes")
            .expect("the producer remains alive after its successful sweep");

        assert_eq!(
            *fast_tx.borrow(),
            newer_fast_observation,
            "a full sweep whose direct reads predate fast evidence must preserve the newer timestamp"
        );
        assert_eq!(requests.history.load(Ordering::SeqCst), 1);
        task.abort();
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exercise project diagnostic throttling against the real fast capture loop"
    )]
    #[tokio::test(start_paused = true)]
    async fn a_project_diagnostics_429_does_not_delay_direct_capture_settings() {
        let server = MockServer::start().await;
        let base = "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct";
        let project_base = format!("{base}/projects/project");
        let account_requests = Arc::new(AtomicUsize::new(0));
        let account_request_count = account_requests.clone();
        Mock::given(method("GET"))
            .and(path(base))
            .respond_with(move |_: &wiremock::Request| {
                account_request_count.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": base,
                    "kind": "AIServices",
                    "properties": {
                        "customSubDomainName": "acct",
                        "endpoint": "https://acct.services.ai.azure.com/",
                        "raiMonitorConfig": null,
                        "userOwnedStorage": []
                    }
                }))
            })
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "token",
                "expires_in": 3600
            })))
            .mount(&server)
            .await;

        let account_diagnostics = Arc::new(AtomicUsize::new(0));
        let account_diagnostic_count = account_diagnostics.clone();
        Mock::given(method("GET"))
            .and(path(format!(
                "{base}/providers/Microsoft.Insights/diagnosticSettings"
            )))
            .respond_with(move |_: &wiremock::Request| {
                account_diagnostic_count.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": []}))
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{base}/projects")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{"name": "project"}]
            })))
            .mount(&server)
            .await;
        for collection in ["connections", "capabilityHosts"] {
            Mock::given(method("GET"))
                .and(path(format!("{base}/{collection}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "value": []
                })))
                .mount(&server)
                .await;
        }

        let project_diagnostic_requests = Arc::new(AtomicUsize::new(0));
        let project_diagnostic_count = project_diagnostic_requests.clone();
        Mock::given(method("GET"))
            .and(path(format!(
                "{project_base}/providers/Microsoft.Insights/diagnosticSettings"
            )))
            .respond_with(move |_: &wiremock::Request| {
                project_diagnostic_count.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "60")
                    .set_body_string("Too Many Requests")
            })
            .mount(&server)
            .await;

        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let config = state().config;
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)
            .expect("test target endpoint parses");
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(5),
            fast_capture_interval: Duration::from_secs(15),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let boot = Instant::now();
        let (capture_tx, _) = watch::channel(boot);
        let (fast_tx, _) = watch::channel(boot);
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let full_task = tokio::spawn(run_capture_audit_loop(
            verifier.clone(),
            config.clone(),
            capture_tx,
            fast_tx.clone(),
            settings,
            failure_tx.clone(),
        ));
        let fast_task = tokio::spawn(run_capture_settings_loop(
            verifier.clone(),
            config.clone(),
            fast_tx.clone(),
            fast_tx.subscribe(),
            settings,
            failure_tx,
        ));

        tokio::time::advance(Duration::from_secs(5)).await;
        yield_until_count(&project_diagnostic_requests, 1).await;
        let mut diagnostic_request_class = None;
        for _ in 0..1000 {
            if verifier
                .arm_retry_deadline(&config, &endpoint, ArmRequestClass::Capture)
                .await
                .is_some()
            {
                diagnostic_request_class = Some(ArmRequestClass::Capture);
                break;
            }
            if verifier
                .arm_retry_deadline(&config, &endpoint, ArmRequestClass::CaptureSettings)
                .await
                .is_some()
            {
                diagnostic_request_class = Some(ArmRequestClass::CaptureSettings);
                break;
            }
            tokio::task::yield_now().await;
        }
        let diagnostic_request_class = diagnostic_request_class
            .expect("the throttled project diagnostic read records a cooldown");
        tokio::time::advance(Duration::from_secs(10)).await;
        yield_until_count(&account_requests, 2).await;
        yield_until_count(&account_diagnostics, 2).await;
        assert!(
            verifier
                .arm_retry_deadline(&config, &endpoint, ArmRequestClass::Capture)
                .await
                .is_some(),
            "the project diagnostics request keeps its slow capture cooldown"
        );
        assert_eq!(
            diagnostic_request_class,
            ArmRequestClass::Capture,
            "project diagnostics must use the slow capture request class"
        );
        assert!(
            verifier
                .arm_retry_deadline(&config, &endpoint, ArmRequestClass::CaptureSettings)
                .await
                .is_none(),
            "the project diagnostics cooldown must not occupy direct capture settings"
        );
        assert!(Instant::now() < boot + Duration::from_secs(60));
        assert!(failure_rx.try_recv().is_err());

        full_task.abort();
        fast_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn fast_capture_settings_poll_at_fifteen_seconds_while_full_sweep_waits() {
        let server = MockServer::start().await;
        let requests = mount_capture_tier_mocks(&server).await;
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(240),
            fast_capture_interval: Duration::from_secs(15),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let boot = Instant::now();
        let (slow_tx, _) = watch::channel(boot);
        let (fast_tx, _) = watch::channel(boot);
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let slow_task = tokio::spawn(run_capture_audit_loop(
            verifier.clone(),
            state().config.clone(),
            slow_tx.clone(),
            fast_tx.clone(),
            settings,
            failure_tx.clone(),
        ));
        let fast_task = tokio::spawn(run_capture_settings_loop(
            verifier,
            state().config,
            fast_tx.clone(),
            fast_tx.subscribe(),
            settings,
            failure_tx,
        ));

        tokio::time::advance(Duration::from_secs(14)).await;
        tokio::task::yield_now().await;
        assert_eq!(requests.account.load(Ordering::SeqCst), 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_until_count(&requests.diagnostics, 1).await;

        assert_eq!(requests.account.load(Ordering::SeqCst), 1);
        assert_eq!(requests.diagnostics.load(Ordering::SeqCst), 1);
        assert_eq!(requests.projects.load(Ordering::SeqCst), 0);
        assert_eq!(requests.history.load(Ordering::SeqCst), 0);
        assert!(failure_rx.try_recv().is_err());
        slow_task.abort();
        fast_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_diagnostic_setting_is_rejected_by_the_next_fast_poll() {
        let server = MockServer::start().await;
        let requests = mount_capture_tier_mocks(&server).await;
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(240),
            fast_capture_interval: Duration::from_secs(15),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let boot = Instant::now();
        let (slow_tx, _) = watch::channel(boot);
        let (fast_tx, _) = watch::channel(boot);
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let slow_task = tokio::spawn(run_capture_audit_loop(
            verifier.clone(),
            state().config.clone(),
            slow_tx.clone(),
            fast_tx.clone(),
            settings,
            failure_tx.clone(),
        ));
        let fast_task = tokio::spawn(run_capture_settings_loop(
            verifier,
            state().config,
            fast_tx.clone(),
            fast_tx.subscribe(),
            settings,
            failure_tx,
        ));

        tokio::time::advance(Duration::from_secs(14)).await;
        requests
            .attach_diagnostic_setting
            .store(true, Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_until_count(&requests.diagnostics, 1).await;
        let reason = yield_until_failure(&mut failure_rx).await;

        assert!(reason.contains("diagnostic setting"), "{reason}");
        assert_eq!(requests.projects.load(Ordering::SeqCst), 0);
        assert_eq!(requests.history.load(Ordering::SeqCst), 0);
        slow_task.abort();
        fast_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn fast_capture_transient_failure_retries_and_refreshes_only_fast_evidence() {
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(240),
            fast_capture_interval: Duration::from_secs(15),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 1,
        };
        let boot = Instant::now();
        let (slow_tx, _) = watch::channel(boot);
        let (fast_tx, _) = watch::channel(boot);
        let mut fast_updates = fast_tx.subscribe();
        let config = state().config;
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let (attempt_tx, mut attempt_rx) = mpsc::unbounded_channel();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempt_count = attempts.clone();
        let verify = move |_config: AzureVerifyConfig| {
            let attempt = attempt_count.fetch_add(1, Ordering::SeqCst) + 1;
            let attempt_tx = attempt_tx.clone();
            async move {
                attempt_tx
                    .send(attempt)
                    .expect("the test receives each fast verification attempt");
                if attempt == 1 {
                    Err(throttled_after(Duration::from_secs(5)))
                } else {
                    Ok(Instant::now())
                }
            }
        };
        let fast_task = tokio::spawn(run_capture_settings_loop_with(
            config.clone(),
            fast_tx.clone(),
            fast_tx.subscribe(),
            settings,
            failure_tx,
            verify,
        ));

        tokio::time::advance(Duration::from_secs(15)).await;
        assert_eq!(
            attempt_rx
                .recv()
                .await
                .expect("first fast verification attempt arrives"),
            1
        );
        let retry_deadline = Instant::now() + Duration::from_secs(5);
        assert!(retry_deadline >= boot + Duration::from_secs(20));
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(*fast_tx.borrow(), boot);
        assert!(failure_rx.try_recv().is_err());

        tokio::time::advance(retry_deadline.saturating_duration_since(Instant::now())).await;
        assert_eq!(
            attempt_rx
                .recv()
                .await
                .expect("the retry arrives at its Retry-After deadline"),
            2
        );
        tokio::time::timeout(Duration::from_secs(1), fast_updates.changed())
            .await
            .expect("successful retry must refresh fast evidence")
            .expect("fast evidence sender remains open");

        assert!(*fast_tx.borrow() >= boot + Duration::from_secs(20));
        assert_eq!(*slow_tx.borrow(), boot);
        assert!(failure_rx.try_recv().is_err());
        fast_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn fast_transient_failures_do_not_move_the_stale_deadline() {
        let server = MockServer::start().await;
        let requests = mount_capture_tier_mocks(&server).await;
        requests.throttle_diagnostics.store(true, Ordering::SeqCst);
        requests
            .diagnostic_retry_after_secs
            .store(5, Ordering::SeqCst);
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let config = state().config;
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)
            .expect("test target endpoint parses");
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(240),
            fast_capture_interval: Duration::from_secs(5),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 1,
        };
        let boot = Instant::now();
        let stale_deadline = boot + settings.fast_capture_freshness_window();
        let (slow_tx, _) = watch::channel(boot);
        let (fast_tx, _) = watch::channel(boot);
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let retry_verifier = verifier.clone();
        let fast_task = tokio::spawn(run_capture_settings_loop(
            verifier,
            config.clone(),
            fast_tx.clone(),
            fast_tx.subscribe(),
            settings,
            failure_tx,
        ));

        let mut retry_deadline = None;
        for expected in 1..=13 {
            tokio::time::advance(Duration::from_secs(5)).await;
            yield_until_count(&requests.diagnostics, expected).await;
            yield_until_count(&requests.throttled_diagnostics, expected).await;
            retry_deadline = Some(
                yield_until_retry_deadline(
                    &retry_verifier,
                    &config,
                    &endpoint,
                    ArmRequestClass::CaptureSettings,
                    retry_deadline,
                )
                .await,
            );
        }
        assert_eq!(requests.diagnostics.load(Ordering::SeqCst), 13);
        assert_eq!(requests.throttled_diagnostics.load(Ordering::SeqCst), 13);
        let until_before_deadline = stale_deadline
            .saturating_duration_since(Instant::now())
            .checked_sub(Duration::from_secs(1))
            .expect("the test is still before the fast evidence deadline");
        tokio::time::advance(until_before_deadline).await;
        tokio::task::yield_now().await;
        assert!(failure_rx.try_recv().is_err());
        assert_eq!(requests.diagnostics.load(Ordering::SeqCst), 13);
        assert_eq!(requests.throttled_diagnostics.load(Ordering::SeqCst), 13);
        assert_eq!(*fast_tx.borrow(), boot);
        assert_eq!(*slow_tx.borrow(), boot);
        tokio::time::advance(Duration::from_secs(1)).await;
        let reason = yield_until_failure(&mut failure_rx).await;

        assert!(
            reason.contains("capture settings verification became stale"),
            "{reason}"
        );
        assert_eq!(*fast_tx.borrow(), boot);
        assert_eq!(*slow_tx.borrow(), boot);
        fast_task.abort();
    }

    async fn wait_for_policy_request(
        policy_attempt_rx: &mut mpsc::UnboundedReceiver<usize>,
        failure_rx: &mut mpsc::UnboundedReceiver<String>,
        context: &str,
    ) -> Result<usize, String> {
        loop {
            match policy_attempt_rx.try_recv() {
                Ok(attempt) => return Ok(attempt),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Err(format!("policy request channel closed {context}"));
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            match failure_rx.try_recv() {
                Ok(reason) => return Err(format!("capture loop failed {context}: {reason}")),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Err(format!("capture failure channel closed {context}"));
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            tokio::task::yield_now().await;
        }
    }

    struct RetryAfterMocks {
        token_requests: std::sync::Arc<AtomicUsize>,
        deployment_requests: std::sync::Arc<AtomicUsize>,
        first_request_rx: mpsc::UnboundedReceiver<()>,
    }

    async fn mount_retry_after_mocks(server: &MockServer) -> RetryAfterMocks {
        let token_requests = std::sync::Arc::new(AtomicUsize::new(0));
        let token_request_count = token_requests.clone();
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(move |_: &wiremock::Request| {
                token_request_count.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "token",
                    "expires_in": 3600
                }))
            })
            .mount(server)
            .await;
        mount_boot_account(server, "acct", 0).await;

        let deployment_path = "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct/deployments";
        let deployment_requests = std::sync::Arc::new(AtomicUsize::new(0));
        let deployment_request_count = deployment_requests.clone();
        let (first_request_tx, first_request_rx) = mpsc::unbounded_channel();
        Mock::given(method("GET"))
            .and(path(deployment_path))
            .respond_with(move |_: &wiremock::Request| {
                let request_number = deployment_request_count.fetch_add(1, Ordering::SeqCst);
                if request_number == 0 {
                    let _ = first_request_tx.send(());
                    ResponseTemplate::new(429)
                        .insert_header("Retry-After", "10")
                        .set_body_string("Too Many Requests")
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "value": [{
                            "name": "claude-sonnet-4-6",
                            "properties": {"model": {
                                "format": "Anthropic",
                                "name": "claude-sonnet-4-6",
                                "version": "1"
                            }}
                        }]
                    }))
                }
            })
            .with_priority(1)
            .mount(server)
            .await;

        RetryAfterMocks {
            token_requests,
            deployment_requests,
            first_request_rx,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn persistent_transient_binding_failures_stop_at_the_stale_deadline() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"access_token": "token"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;
        let verifier =
            AzureVerifier::with_endpoints(reqwest::Client::new(), server.uri(), server.uri());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(30),
            fast_capture_interval: Duration::from_secs(30),
            deployment_interval: Duration::from_millis(100),
            transient_failure_limit: 3,
        };
        let last_success = Instant::now();
        let task = tokio::spawn(run_deployment_binding_loop(
            verifier,
            state().config,
            watch::channel(last_success).0,
            settings,
            tx,
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(199)).await;
        tokio::task::yield_now().await;
        assert!(
            rx.try_recv().is_err(),
            "transient failures must not stop serving before the evidence deadline"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        let reason = rx.recv().await.expect("staleness must report a failure");
        task.abort();
        assert!(
            reason.contains("became stale"),
            "transient failures must not stop serving before the evidence deadline: {reason}"
        );
        assert!(
            Instant::now().duration_since(last_success) >= Duration::from_millis(200),
            "verification must remain active until the two-interval stale deadline"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_capture_deployment_throttle_does_not_delay_its_binding_poll() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "token",
                "expires_in": 3600
            })))
            .mount(&server)
            .await;
        mount_boot_account(&server, "acct", 0).await;

        let config = state().config;
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)
            .expect("test target endpoint parses");
        let deployment_path = "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct/deployments";
        let deployment_requests = std::sync::Arc::new(AtomicUsize::new(0));
        let request_count = deployment_requests.clone();
        Mock::given(method("GET"))
            .and(path(deployment_path))
            .respond_with(move |_: &wiremock::Request| {
                if request_count.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(429)
                        .insert_header("Retry-After", "60")
                        .set_body_string("Too Many Requests")
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "value": [{
                            "name": "claude-sonnet-4-6",
                            "properties": {"model": {
                                "format": "Anthropic",
                                "name": "claude-sonnet-4-6",
                                "version": "1"
                            }}
                        }]
                    }))
                }
            })
            .with_priority(1)
            .mount(&server)
            .await;

        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let first_read = verifier.fetch_arm_deployments(&config, &endpoint).await;
        assert!(
            first_read.failure.is_some(),
            "the capture deployment read is throttled"
        );
        let throttled_at = Instant::now();
        assert!(
            verifier
                .arm_retry_deadline(&config, &endpoint, ArmRequestClass::CaptureDeployment)
                .await
                .is_some(),
            "the capture deployment read keeps its retry deadline"
        );
        assert!(
            verifier
                .arm_retry_deadline(&config, &endpoint, ArmRequestClass::Binding)
                .await
                .is_none(),
            "the binding request class has no capture deployment cooldown"
        );

        verifier
            .verify_deployment_bindings(&config)
            .await
            .expect("the independent binding poll succeeds");

        assert_eq!(deployment_requests.load(Ordering::SeqCst), 2);
        assert!(Instant::now() < throttled_at + Duration::from_secs(60));
    }

    #[tokio::test(start_paused = true)]
    async fn a_binding_retry_honors_ten_second_retry_after_inside_the_120_second_window() {
        let server = MockServer::start().await;
        let RetryAfterMocks {
            token_requests,
            deployment_requests,
            mut first_request_rx,
        } = mount_retry_after_mocks(&server).await;

        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let retry_probe = verifier.clone();
        let config = state().config;
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)
            .expect("test target endpoint parses");
        let first_error = verifier
            .verify_deployment_bindings(&config)
            .await
            .expect_err("first binding read is throttled");
        assert_eq!(
            classify_verification_error(&first_error),
            VerificationFailureKind::Transient
        );
        assert!(first_request_rx.try_recv().is_ok());
        assert_eq!(deployment_requests.load(Ordering::SeqCst), 1);
        let first_failure_at = Instant::now();
        let retry_deadline = retry_probe
            .wait_for_arm_retry_deadline(&config, &endpoint, ArmRequestClass::Binding)
            .await;
        assert!(
            retry_deadline >= first_failure_at + Duration::from_secs(10),
            "the binding cooldown must preserve Retry-After"
        );

        let retry_verifier = verifier.clone();
        let retry_config = config.clone();
        let retry = tokio::spawn(async move {
            retry_verifier
                .verify_deployment_bindings(&retry_config)
                .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(9)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            deployment_requests.load(Ordering::SeqCst),
            1,
            "the second ARM read must wait for the full Retry-After interval"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        retry
            .await
            .expect("retry task remains active")
            .expect("the Retry-After retry recovers");
        let recovered_at = Instant::now();
        assert!(
            recovered_at >= first_failure_at + Duration::from_secs(10),
            "success must not occur before Retry-After"
        );
        assert!(
            recovered_at < first_failure_at + Duration::from_secs(120),
            "the Retry-After retry must leave headroom inside the 120 second binding window"
        );
        assert_eq!(deployment_requests.load(Ordering::SeqCst), 2);
        assert_eq!(token_requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn one_targets_capture_cooldown_does_not_starve_another_targets_binding_check() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "token",
                "expires_in": 3600
            })))
            .mount(&server)
            .await;

        let mut config_a = state().config;
        config_a.endpoint = "https://acct-a.services.ai.azure.com".to_owned();
        let mut config_b = config_a.clone();
        config_b.endpoint = "https://acct-b.services.ai.azure.com".to_owned();
        let endpoint_b = parse_azure_endpoint(config_b.provider, &config_b.endpoint)
            .expect("second target endpoint parses");
        mount_boot_account(&server, "acct-a", 0).await;
        mount_boot_account(&server, "acct-b", 0).await;
        let account_b_path = "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct-b";
        Mock::given(method("GET"))
            .and(path(format!("{account_b_path}/projects")))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "60")
                    .set_body_string("Too Many Requests"),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        let deployment_a_path = "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct-a/deployments";
        let deployment_requests = std::sync::Arc::new(AtomicUsize::new(0));
        let request_count = deployment_requests.clone();
        Mock::given(method("GET"))
            .and(path(deployment_a_path))
            .respond_with(move |_: &wiremock::Request| {
                request_count.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "value": [{"name":"claude-sonnet-4-6","properties":{"model":{
                        "format":"Anthropic","name":"claude-sonnet-4-6","version":"1"
                    }}}]
                }))
            })
            .with_priority(1)
            .mount(&server)
            .await;
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let capture = verifier
            .fetch_children(
                &config_b,
                &endpoint_b,
                crate::arm::ArmScope::Account,
                "projects",
            )
            .await;
        assert!(capture.failure.is_some());
        let retry_deadline = verifier
            .wait_for_arm_retry_deadline(&config_b, &endpoint_b, ArmRequestClass::Capture)
            .await;
        let binding_started_at = Instant::now();
        verifier
            .verify_deployment_bindings(&config_a)
            .await
            .expect("the other target's binding check remains available");
        assert_eq!(deployment_requests.load(Ordering::SeqCst), 1);
        let deployment_request_at = Instant::now();
        assert!(
            deployment_request_at >= binding_started_at,
            "the binding request finishes after its test-side start"
        );
        assert!(
            deployment_request_at < retry_deadline,
            "binding started at {binding_started_at:?}, completed at {deployment_request_at:?}, cooldown ends at {retry_deadline:?}"
        );
    }

    #[tokio::test]
    async fn a_single_transient_binding_poll_failure_retries_with_backoff() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"access_token": "token"})),
            )
            .mount(&server)
            .await;
        mount_boot_account(&server, "acct", 0).await;

        let deployment_path = "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct/deployments";
        let request_count = std::sync::Arc::new(AtomicUsize::new(0));
        let count_for_response = request_count.clone();
        Mock::given(method("GET"))
            .and(path(deployment_path))
            .respond_with(move |_: &wiremock::Request| {
                if count_for_response.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(429).set_body_string("Too Many Requests")
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "value": [{
                            "name": "claude-sonnet-4-6",
                            "properties": {"model": {
                                "format": "Anthropic",
                                "name": "claude-sonnet-4-6",
                                "version": "1"
                            }}
                        }]
                    }))
                }
            })
            .with_priority(1)
            .mount(&server)
            .await;

        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(30),
            fast_capture_interval: Duration::from_secs(30),
            deployment_interval: Duration::from_secs(3),
            transient_failure_limit: 3,
        };
        let boot = Instant::now()
            .checked_sub(settings.deployment_interval)
            .expect("test runtime has elapsed time");
        let binding_verified_at = watch::channel(boot).0;
        let mut updates = binding_verified_at.subscribe();
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_deployment_binding_loop(
            verifier,
            state().config,
            binding_verified_at,
            settings,
            failure_tx,
        ));

        tokio::time::timeout(Duration::from_secs(2), updates.changed())
            .await
            .expect("the transient response must be retried before the stale deadline")
            .expect("the binding poll loop remains alive after recovery");
        assert!(
            *updates.borrow() > boot,
            "success updates the binding timestamp"
        );
        assert_eq!(request_count.load(Ordering::SeqCst), 2);
        assert!(
            failure_rx.try_recv().is_err(),
            "one transient failure followed by success must not request shutdown"
        );
        assert!(!task.is_finished());
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn stalled_read_expires_at_last_success_with_controlled_time() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "arm-token"
            })))
            .mount(&server)
            .await;
        let account_path =
            "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct";
        Mock::given(method("GET"))
            .and(path(account_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": account_path,
                "kind": "AIServices",
                "properties": {
                    "customSubDomainName": "acct",
                    "endpoint": "https://acct.services.ai.azure.com/"
                }
            })))
            .mount(&server)
            .await;
        let reading = std::sync::Arc::new(tokio::sync::Notify::new());
        let notify = reading.clone();
        Mock::given(method("GET"))
            .and(path(format!("{account_path}/deployments")))
            .respond_with(move |_: &wiremock::Request| {
                notify.notify_one();
                ResponseTemplate::new(200).set_delay(Duration::from_secs(5))
            })
            .mount(&server)
            .await;

        let verifier =
            AzureVerifier::with_endpoints(reqwest::Client::new(), server.uri(), server.uri());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(30),
            fast_capture_interval: Duration::from_secs(30),
            deployment_interval: Duration::from_millis(100),
            transient_failure_limit: 3,
        };
        let last_success = Instant::now();
        let task = tokio::spawn(run_deployment_binding_loop(
            verifier,
            state().config,
            watch::channel(last_success).0,
            settings,
            tx,
        ));
        reading.notified().await;
        tokio::time::pause();
        let remaining = (last_success + Duration::from_millis(200)) - Instant::now();
        tokio::time::advance(
            remaining
                .checked_sub(Duration::from_millis(1))
                .expect("ARM read began before stale deadline"),
        )
        .await;
        tokio::task::yield_now().await;
        assert!(
            rx.try_recv().is_err(),
            "must not expire before last-success deadline"
        );
        tokio::time::advance(Duration::from_millis(2)).await;
        tokio::task::yield_now().await;
        let result = rx
            .try_recv()
            .expect("must expire at last-success deadline, not per-attempt deadline");
        task.abort();
        assert!(result.contains("became stale"), "{result}");
    }

    #[tokio::test]
    async fn slow_capture_sweep_does_not_starve_deployment_poll() {
        let server = MockServer::start().await;
        mount_activity_log(&server).await;
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "arm-token"
            })))
            .mount(&server)
            .await;
        let account_path =
            "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct";
        Mock::given(method("GET"))
            .and(path(account_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": account_path,
                "kind": "AIServices",
                "properties": {
                    "customSubDomainName": "acct",
                    "endpoint": "https://acct.services.ai.azure.com/"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{account_path}/projects")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": []
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "{account_path}/providers/Microsoft.Insights/diagnosticSettings"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(500))
                    .set_body_json(serde_json::json!({"value": []})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{account_path}/deployments")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{"name":"claude-sonnet-4-6","properties":{"model":{"format":"Anthropic","name":"claude-haiku-4-5"}}}]
            })))
            .mount(&server)
            .await;

        let verifier =
            AzureVerifier::with_endpoints(reqwest::Client::new(), server.uri(), server.uri());
        let (fatal_tx, fatal_rx) = oneshot::channel();
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_millis(10),
            fast_capture_interval: Duration::from_millis(10),
            deployment_interval: Duration::from_millis(20),
            transient_failure_limit: 3,
        };
        let task = tokio::spawn(run_periodic_azure_verification_with_verifier(
            verifier,
            vec![AzureVerifiedTarget::new(
                state().config,
                Instant::now(),
                Instant::now(),
            )],
            settings,
            fatal_tx,
        ));
        let reason = tokio::time::timeout(Duration::from_millis(250), fatal_rx)
            .await
            .expect("deployment poll must run before the slow capture sweep completes")
            .expect("periodic verifier must report the deployment failure");
        assert!(reason.contains("deployment binding"), "{reason}");
        task.abort();
    }

    #[test]
    fn deployment_success_does_not_clear_capture_failures_and_recovery_resets_them() {
        let mut state = state();
        for _ in 0..2 {
            assert!(record_result(
                &mut state,
                Err(throttled()),
                VerificationOperation::CaptureAudit,
                3,
            )
            .is_none());
            assert!(record_result(
                &mut state,
                Ok(()),
                VerificationOperation::DeploymentBinding,
                3,
            )
            .is_none());
        }

        assert!(record_result(
            &mut state,
            Err(throttled()),
            VerificationOperation::CaptureAudit,
            3,
        )
        .is_none());
        assert_eq!(state.capture_failures, 3);
        assert!(
            record_result(&mut state, Ok(()), VerificationOperation::CaptureAudit, 3,).is_none()
        );
        assert_eq!(state.capture_failures, 0);
    }

    #[tokio::test]
    async fn stale_capture_evidence_stops_the_periodic_verifier() {
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(60),
            fast_capture_interval: Duration::from_secs(60),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let stale_capture_at = Instant::now()
            .checked_sub(settings.capture_freshness_window())
            .expect("test runtime has elapsed time");
        let capture_verified_at = watch::channel(stale_capture_at).0;
        let fast_capture_verified_at = watch::channel(stale_capture_at).0;
        let verifier = AzureVerifier::with_endpoints(
            reqwest::Client::new(),
            "http://127.0.0.1:1",
            "http://127.0.0.1:1",
        );
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_capture_audit_loop(
            verifier,
            state().config,
            capture_verified_at,
            fast_capture_verified_at,
            settings,
            failure_tx,
        ));

        let reason = tokio::time::timeout(Duration::from_millis(100), failure_rx.recv())
            .await
            .expect("stale capture evidence must trigger shutdown")
            .expect("staleness reason");
        assert!(
            reason.contains("owner-capture verification became stale"),
            "{reason}"
        );
        task.abort();
    }
    #[tokio::test(start_paused = true)]
    async fn persistent_capture_failures_make_readiness_stale_at_its_original_deadline() {
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            "http://127.0.0.1:1",
            "http://127.0.0.1:1",
        );
        let config = state().config;
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(10),
            fast_capture_interval: Duration::from_secs(10),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let boot = Instant::now();
        let target = AzureVerifiedTarget::new(config.clone(), boot, boot);
        let readiness = crate::AzureBindingReadiness {
            targets: vec![target.clone()],
            binding_window: Duration::from_secs(120),
            fast_capture_window: settings.fast_capture_freshness_window(),
            capture_window: settings.capture_freshness_window(),
        };
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_capture_audit_loop(
            verifier,
            config.clone(),
            target.capture_verified_at.clone(),
            target.fast_capture_verified_at.clone(),
            settings,
            failure_tx,
        ));

        assert!(readiness.is_fresh());
        tokio::time::advance(settings.interval).await;
        tokio::task::yield_now().await;
        assert!(readiness.is_fresh());
        let stale_deadline = boot + settings.capture_freshness_window();
        let before_deadline = (stale_deadline - Instant::now())
            .checked_sub(Duration::from_secs(1))
            .expect("test remains inside the capture evidence window");
        tokio::time::advance(before_deadline).await;
        tokio::task::yield_now().await;
        assert!(
            readiness.is_fresh(),
            "the prior successful evidence remains fresh until its deadline"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;

        assert!(
            !readiness.is_fresh(),
            "persistent failures must not move the original capture deadline"
        );
        let reason = failure_rx
            .try_recv()
            .expect("the capture loop reports staleness at the deadline");
        assert!(reason.contains("owner-capture verification became stale"));
        task.abort();
    }

    async fn mount_boot_account(server: &MockServer, account: &str, delay: u64) {
        mount_activity_log(server).await;
        let base = format!("/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/{account}");
        Mock::given(method("GET")).and(path(base.clone())).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id":base, "kind":"AIServices", "properties":{"customSubDomainName":account,"endpoint":format!("https://{account}.services.ai.azure.com/")}
            }))).mount(server).await;
        for collection in [
            "projects",
            "connections",
            "capabilityHosts",
            "providers/Microsoft.Insights/diagnosticSettings",
        ] {
            let response =
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"value":[]}));
            let response = if collection == "projects" {
                response.set_delay(Duration::from_millis(delay))
            } else {
                response
            };
            Mock::given(method("GET"))
                .and(path(format!("{base}/{collection}")))
                .respond_with(response)
                .mount(server)
                .await;
        }
        Mock::given(method("GET")).and(path(format!("{base}/deployments"))).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"value":[{
                "name":"claude-sonnet-4-6","properties":{"model":{"format":"Anthropic","name":"claude-sonnet-4-6","version":"1"}}
            }]}))).mount(server).await;
    }

    fn openai_config() -> AzureVerifyConfig {
        let mut config = state().config;
        config.provider = AzureProvider::OpenAi;
        config.endpoint = "https://acct.openai.azure.com".to_owned();
        config
    }

    async fn mount_openai_periodic_account(server: &MockServer) {
        mount_activity_log(server).await;
        let base = "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct";
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "token",
                "expires_in": 3600
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(base))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": base,
                "kind": "OpenAI",
                "properties": {
                    "customSubDomainName": "acct",
                    "endpoint": "https://acct.openai.azure.com/"
                }
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "{base}/providers/Microsoft.Insights/diagnosticSettings"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": []
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{base}/deployments")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{
                    "name": "gpt-5.5",
                    "properties": {
                        "model": {
                            "format": "OpenAI",
                            "name": "gpt-5.5",
                            "version": "2025-08-07"
                        },
                        "raiPolicyName": "async-policy"
                    }
                }]
            })))
            .mount(server)
            .await;
    }

    async fn mount_activity_log(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path_regex(
                r"^/subscriptions/[^/]+/providers/Microsoft\.Insights/eventtypes/management/values$",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": []
            })))
            .with_priority(10)
            .mount(server)
            .await;
    }

    fn async_policy_response() -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "async-policy",
            "properties": {
                "mode": "Asynchronous_filter",
                "contentFilters": []
            }
        }))
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercise the full capture retry and freshness update in one scenario"
    )]
    async fn a_policy_429_at_240_retries_after_retry_after_and_keeps_the_worker_up() {
        let server = MockServer::start().await;
        mount_openai_periodic_account(&server).await;
        let policy_path = "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct/raiPolicies/async-policy";
        let policy_requests = std::sync::Arc::new(AtomicUsize::new(0));
        let count_for_response = policy_requests.clone();
        let policy_attempted = std::sync::Arc::new(tokio::sync::Notify::new());
        let notify_attempt = policy_attempted.clone();
        Mock::given(method("GET"))
            .and(path(policy_path))
            .respond_with(move |_: &wiremock::Request| {
                let attempt = count_for_response.fetch_add(1, Ordering::SeqCst);
                notify_attempt.notify_one();
                if attempt == 0 {
                    ResponseTemplate::new(429)
                        .insert_header("Retry-After", "1")
                        .set_body_string("Too Many Requests")
                } else {
                    async_policy_response()
                }
            })
            .mount(&server)
            .await;

        let config = openai_config();
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint).expect("endpoint");
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(240),
            fast_capture_interval: Duration::from_secs(240),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let boot = Instant::now()
            .checked_sub(Duration::from_secs(240))
            .expect("test runtime has elapsed time");
        let target = AzureVerifiedTarget::new(config.clone(), boot, boot);
        let mut capture_updates = target.capture_verified_at.subscribe();
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_capture_audit_loop(
            verifier.clone(),
            config.clone(),
            target.capture_verified_at.clone(),
            target.fast_capture_verified_at.clone(),
            settings,
            failure_tx,
        ));
        tokio::task::yield_now().await;

        let early_failure = tokio::select! {
            () = policy_attempted.notified() => None,
            reason = failure_rx.recv() => reason,
        };
        assert!(
            early_failure.is_none(),
            "capture verification failed before the policy read: {early_failure:?}"
        );
        let retry_result = tokio::select! {
            deadline = verifier.wait_for_arm_retry_deadline(
                &config,
                &endpoint,
                ArmRequestClass::StreamingPolicy,
            ) => Some(deadline),
            reason = failure_rx.recv() => {
                assert!(reason.is_none(), "policy 429 failed before its cooldown was recorded: {reason:?}");
                None
            }
        };
        let retry_deadline = retry_result.expect("policy retry cooldown is recorded");
        assert!(
            retry_deadline >= boot + Duration::from_secs(241),
            "the policy retry preserves its Retry-After"
        );
        let first_failure_at = Instant::now();
        assert!(first_failure_at.duration_since(boot) >= Duration::from_secs(240));
        let before_retry = retry_deadline.duration_since(first_failure_at);
        let wait_before_retry = before_retry
            .checked_sub(Duration::from_millis(100))
            .expect("retry cooldown leaves a 100 ms observation window");
        tokio::time::sleep(wait_before_retry).await;
        assert_eq!(policy_requests.load(Ordering::SeqCst), 1);
        assert!(
            failure_rx.try_recv().is_err(),
            "a transient policy 429 must not shut down the worker"
        );
        assert_eq!(*capture_updates.borrow(), boot);

        let early_failure = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::select! {
                changed = capture_updates.changed() => {
                    assert!(changed.is_ok(), "capture loop remains alive after policy recovery");
                    None
                }
                reason = failure_rx.recv() => reason,
            }
        })
        .await
        .expect("the policy retry succeeds inside the capture freshness window");
        assert!(
            early_failure.is_none(),
            "a single policy 429 must recover inside the freshness window: {early_failure:?}"
        );
        assert!(
            *capture_updates.borrow() >= retry_deadline,
            "successful policy resolution refreshes capture freshness after Retry-After"
        );
        assert_eq!(policy_requests.load(Ordering::SeqCst), 2);
        assert!(failure_rx.try_recv().is_err());
        assert!(!task.is_finished());
        task.abort();
        let _ = task.await;
    }

    #[tokio::test(start_paused = true)]
    #[expect(
        clippy::too_many_lines,
        reason = "exercise synchronized policy retries through the exact capture freshness deadline"
    )]
    async fn persistent_policy_failures_stop_at_the_540_second_capture_deadline() {
        let server = MockServer::start().await;
        mount_openai_periodic_account(&server).await;
        let policy_path = "/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct/raiPolicies/async-policy";
        let policy_requests = std::sync::Arc::new(AtomicUsize::new(0));
        let count_for_response = policy_requests.clone();
        let (policy_attempt_tx, mut policy_attempt_rx) = mpsc::unbounded_channel();
        Mock::given(method("GET"))
            .and(path(policy_path))
            .respond_with(move |_: &wiremock::Request| {
                let attempt = count_for_response.fetch_add(1, Ordering::SeqCst);
                let _ = policy_attempt_tx.send(attempt);
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "3")
                    .set_body_string("Too Many Requests")
            })
            .mount(&server)
            .await;

        let config = openai_config();
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint).expect("endpoint");
        let verifier = AzureVerifier::with_endpoints(
            test_client_without_idle_timeout(),
            server.uri(),
            server.uri(),
        );
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(240),
            fast_capture_interval: Duration::from_secs(240),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let boot = Instant::now()
            .checked_sub(Duration::from_secs(535))
            .expect("test runtime has elapsed time");
        let stale_deadline = boot + settings.capture_freshness_window();
        let target = AzureVerifiedTarget::new(config.clone(), boot, boot);
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_capture_audit_loop(
            verifier.clone(),
            config.clone(),
            target.capture_verified_at.clone(),
            target.fast_capture_verified_at.clone(),
            settings,
            failure_tx,
        ));

        let first_attempt = wait_for_policy_request(
            &mut policy_attempt_rx,
            &mut failure_rx,
            "before the first policy request",
        )
        .await
        .expect("first policy request arrives before capture staleness");
        assert_eq!(first_attempt, 0);
        let first_retry_deadline = loop {
            if let Some(deadline) = verifier
                .arm_retry_deadline(&config, &endpoint, ArmRequestClass::StreamingPolicy)
                .await
            {
                break Ok(deadline);
            }
            match failure_rx.try_recv() {
                Ok(reason) => {
                    break Err(format!(
                        "capture loop failed before recording the first retry deadline: {reason}"
                    ));
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    break Err(
                        "capture failure channel closed before first retry deadline".to_owned()
                    );
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            tokio::task::yield_now().await;
        }
        .expect("first retry deadline is recorded before capture staleness");
        assert!(first_retry_deadline < stale_deadline);
        tokio::time::advance(first_retry_deadline - Instant::now()).await;

        let second_attempt = wait_for_policy_request(
            &mut policy_attempt_rx,
            &mut failure_rx,
            "before the policy retry",
        )
        .await
        .expect("second policy request arrives before capture staleness");
        assert_eq!(second_attempt, 1);
        let retry_deadline = loop {
            if let Some(deadline) = verifier
                .arm_retry_deadline(&config, &endpoint, ArmRequestClass::StreamingPolicy)
                .await
            {
                break Ok(deadline);
            }
            match failure_rx.try_recv() {
                Ok(reason) => {
                    break Err(format!(
                        "capture loop failed before recording the second retry deadline: {reason}"
                    ));
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    break Err(
                        "capture failure channel closed before second retry deadline".to_owned(),
                    );
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            tokio::task::yield_now().await;
        }
        .expect("second retry deadline is recorded before capture staleness");
        assert!(retry_deadline >= stale_deadline);
        assert_eq!(policy_requests.load(Ordering::SeqCst), 2);
        assert_eq!(*target.capture_verified_at.borrow(), boot);
        assert!(Instant::now() < stale_deadline);
        assert!(failure_rx.try_recv().is_err());
        assert_eq!(*target.capture_verified_at.borrow(), boot);
        tokio::time::advance(stale_deadline - Instant::now()).await;
        let reason = failure_rx
            .recv()
            .await
            .expect("capture loop reports its stale evidence at the deadline");
        assert_eq!(Instant::now(), stale_deadline);
        assert!(
            reason.contains("owner-capture verification became stale"),
            "{reason}"
        );
        task.await
            .expect("capture loop exits after reporting stale evidence");
    }

    #[tokio::test]
    async fn aged_boot_binding_is_polled_before_its_inherited_deadline() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"access_token": "token"})),
            )
            .mount(&server)
            .await;
        mount_boot_account(&server, "acct", 0).await;
        let verifier =
            AzureVerifier::with_endpoints(reqwest::Client::new(), server.uri(), server.uri());
        let boot = Instant::now()
            .checked_sub(Duration::from_millis(1500))
            .expect("boot timestamp");
        let target = AzureVerifiedTarget::new(state().config, boot, boot);
        let mut updates = target.binding_verified_at.subscribe();
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(30),
            fast_capture_interval: Duration::from_secs(30),
            deployment_interval: Duration::from_secs(1),
            transient_failure_limit: 3,
        };
        let readiness = crate::AzureBindingReadiness {
            targets: vec![target.clone()],
            binding_window: settings.deployment_interval * 2,
            fast_capture_window: settings.fast_capture_freshness_window(),
            capture_window: settings.capture_freshness_window(),
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_deployment_binding_loop(
            verifier,
            target.config,
            target.binding_verified_at,
            settings,
            tx,
        ));
        tokio::time::timeout(Duration::from_millis(500), updates.changed())
            .await
            .expect("successful poll must publish its timestamp")
            .expect("poll remains alive");
        assert!(*updates.borrow() > boot);
        assert!(readiness.is_fresh());
        task.abort();
        tokio::time::pause();
        tokio::time::advance(settings.deployment_interval * 2).await;
        assert!(!readiness.is_fresh());
    }

    #[tokio::test]
    async fn catalog_named_model_drift_after_boot_stops_the_periodic_verifier() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"access_token":"token"})),
            )
            .mount(&server)
            .await;
        mount_boot_account(&server, "acct", 0).await;
        let verifier =
            AzureVerifier::with_endpoints(reqwest::Client::new(), server.uri(), server.uri());
        let config = state().config;
        let boot = verifier
            .verify_target_with_timestamp(&config)
            .await
            .expect("honest boot");
        Mock::given(method("GET"))
            .and(path("/subscriptions/subscription/resourceGroups/resource-group/providers/Microsoft.CognitiveServices/accounts/acct/deployments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"value":[{
                "name":"claude-sonnet-4-6","properties":{"model":{"format":"Anthropic","name":"claude-haiku-4-5"}}
            }]})))
            .with_priority(1)
            .mount(&server).await;
        let (tx, rx) = oneshot::channel();
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(30),
            fast_capture_interval: Duration::from_secs(30),
            deployment_interval: Duration::from_millis(100),
            transient_failure_limit: 3,
        };
        let task = tokio::spawn(run_periodic_azure_verification_with_verifier(
            verifier,
            vec![AzureVerifiedTarget::new(config, boot, boot)],
            settings,
            tx,
        ));
        let result = tokio::time::timeout(Duration::from_secs(1), rx).await;
        task.abort();
        let reason = result
            .expect("poll must detect drift")
            .expect("fatal signal");
        assert!(reason.contains("definitive"), "{reason}");
        assert!(reason.contains("claude-sonnet-4-6"), "{reason}");
        assert!(reason.contains("claude-haiku-4-5"), "{reason}");
    }

    #[tokio::test]
    async fn boot_age_survives_a_later_targets_slow_sweep() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"access_token":"token"})),
            )
            .mount(&server)
            .await;
        mount_boot_account(&server, "acct", 0).await;
        mount_boot_account(&server, "acct2", 300).await;
        let verifier =
            AzureVerifier::with_endpoints(reqwest::Client::new(), server.uri(), server.uri());
        let first = state().config;
        let mut second = first.clone();
        second.endpoint = "https://acct2.services.ai.azure.com".to_owned();
        // Same sequential boot-gate control flow as verify_azure_config_from_env.
        let last_success = verifier
            .verify_target_with_timestamp(&first)
            .await
            .expect("first boot binding");
        verifier
            .verify_target(&second)
            .await
            .expect("valid fixture");
        assert!(last_success.elapsed() > Duration::from_millis(200));
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(30),
            fast_capture_interval: Duration::from_secs(30),
            deployment_interval: Duration::from_millis(100),
            transient_failure_limit: 3,
        };
        let mut targets = vec![AzureVerifiedTarget::new(
            first.clone(),
            last_success,
            last_success,
        )];
        crate::refresh_expired_bindings(&verifier, &mut targets, settings)
            .await
            .expect("earlier target must be refreshed after later sweep");
        assert!(*targets[0].binding_verified_at.borrow() > last_success);
        server.reset().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;
        let mut expired = vec![AzureVerifiedTarget::new(
            first.clone(),
            last_success,
            last_success,
        )];
        assert!(
            crate::refresh_expired_bindings(&verifier, &mut expired, settings)
                .await
                .is_err(),
            "unverifiable expired boot evidence must prevent startup"
        );
        let (tx, mut rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_deployment_binding_loop(
            verifier,
            first,
            watch::channel(last_success).0,
            PeriodicAzureVerifySettings {
                interval: Duration::from_secs(30),
                fast_capture_interval: Duration::from_secs(30),
                deployment_interval: Duration::from_millis(100),
                transient_failure_limit: 3,
            },
            tx,
        ));
        let result = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await;
        task.abort();
        assert!(matches!(result, Ok(Some(_))), "boot verification is already older than two intervals, but starting the loop granted another stale window");
    }

    #[tokio::test]
    async fn expired_boot_capture_evidence_is_refreshed_before_readiness() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"access_token": "token"})),
            )
            .mount(&server)
            .await;
        mount_boot_account(&server, "acct", 0).await;
        let verifier =
            AzureVerifier::with_endpoints(reqwest::Client::new(), server.uri(), server.uri());
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(30),
            fast_capture_interval: Duration::from_secs(30),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let binding_verified_at = Instant::now();
        let capture_verified_at = binding_verified_at
            .checked_sub(settings.capture_freshness_window() + Duration::from_secs(1))
            .expect("test runtime has elapsed time");
        let mut targets = vec![AzureVerifiedTarget::new(
            state().config,
            binding_verified_at,
            capture_verified_at,
        )];

        crate::refresh_expired_bindings(&verifier, &mut targets, settings)
            .await
            .expect("capture sweep must refresh before readiness");
        assert!(*targets[0].capture_verified_at.borrow() > capture_verified_at);
        assert!(
            *targets[0].binding_verified_at.borrow() >= binding_verified_at,
            "the full refresh also returns a fresh binding observation"
        );
    }
}
