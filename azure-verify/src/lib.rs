//! Azure owner-capture verification — one implementation, two callers.
//!
//! `attestd` runs it inside the CVM as a fail-closed boot gate (and then
//! periodically); `gmcli doctor` runs the *same* code on the operator's machine
//! as a preflight, so a `doctor` PASS means the boot gate will pass too. The two
//! must never drift: a preflight that green-lights a deploy the enclave then
//! crashloops on is worse than no preflight at all — hence one crate rather than
//! a second, "equivalent" implementation.
//!
//! The crate intentionally uses a narrow `reqwest` + serde surface instead of
//! Azure SDK crates, and issues read-only requests exclusively.

mod arm;
mod binding;
mod checks;
mod config;
mod endpoint;
mod error;
mod history;
mod periodic;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use serde_json::Value;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use crate::arm::{ArmDeploymentList, ArmRequestClass, ArmScope, AzureHttpStatusError, PagedRead};
use crate::checks::{
    assert_account_binding, assert_no_capture_children, assert_no_diagnostic_capture,
    assess_streaming_configuration, is_canonical_rai_policy_name, log_streaming_assessment,
    split_azure_governed_deployments, AI_SERVICES_KIND,
};
use crate::config::{configured_targets_from_env, PeriodicAzureVerifySettings};
use crate::endpoint::{parse_azure_endpoint, AzureEndpoint};
use crate::history::{assess_events, doctor_read_range, read_activity_log, HistoryReadRange};
use crate::periodic::run_periodic_azure_verification;

pub use crate::arm::{AzureVerifier, LOGIN_BASE_URL, MANAGEMENT_BASE_URL};
pub use crate::binding::{AzureDeployment, DeploymentBinding};
pub use crate::config::{AzureProvider, AzureVerifyConfig};
pub use crate::history::{AzureChangeKind, AzureChangeRecord};

/// The child collections an operator can attach a prompt-content sink to. Both
/// must be empty on the account and on every project.
const CAPTURE_COLLECTIONS: [&str; 2] = ["connections", "capabilityHosts"];

/// What every read in one target's sweep needs: the ARM coordinates and parsed
/// data-plane endpoint. Tokens are resolved for each individual request.
struct Sweep<'a> {
    config: &'a AzureVerifyConfig,
    endpoint: &'a AzureEndpoint,
}

/// One ARM scope inside that sweep: the account, or one of its projects.
struct SweptScope<'a> {
    scope: ArmScope<'a>,
    resource_id: String,
    /// `connections` and `capabilityHosts` exist only under an `AIServices`
    /// account (and its projects); asking a classic `kind: OpenAI` account for
    /// them 404s.
    has_child_collections: bool,
}

/// Every owner-capture violation found on one Azure target, in the order the
/// checks run.
///
/// This is the shared verdict: `attestd` collapses it to pass/fail
/// (`into_result`) at boot, and `gmcli doctor` prints the same findings — each
/// already carrying the `az` command that clears it — as checklist lines.
#[derive(Debug, Clone)]
pub struct AzureAudit {
    /// Which upstream the audited account backs.
    pub provider: AzureProvider,
    /// The data-plane host the target is configured with.
    pub host: String,
    /// The ARM resource id of the account, once it is bound to `host`.
    pub resource_id: Option<String>,
    /// How many Foundry projects were swept alongside the account.
    pub projects_swept: usize,
    /// False when an ARM read failed part-way and the sweep could not finish, so
    /// `findings` is a floor on what is wrong with the account, not the whole of
    /// it. Only ever observed alongside a non-empty `findings` — a truncated
    /// sweep of an otherwise clean account is a transport error, not an audit.
    pub swept_completely: bool,
    /// One message per violation, each ending in the fix.
    pub findings: Vec<String>,
    /// Change records doctor lists after the capture findings.
    pub change_history: Vec<AzureChangeRecord>,
    /// True only when the complete Activity Log response was read.
    pub change_history_read: bool,
    /// Deployments actually read, including any pages before a paging failure.
    pub deployments: Vec<AzureDeployment>,
    /// The instant at which the complete deployment binding was successfully
    /// checked. The full audit may perform slower policy reads afterwards, so
    /// this must be captured at the binding check rather than at audit return.
    binding_verified_at: Option<Instant>,
    /// When the account resource and its diagnostic settings were both read
    /// successfully. Later collection, history, deployment, and policy reads do
    /// not make this direct observation newer.
    capture_settings_verified_at: Option<Instant>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct VerificationTimestamps {
    pub(crate) binding: Instant,
    pub(crate) capture: Instant,
    pub(crate) direct_capture: Instant,
}

/// A target that passed the boot gate, including the binding timestamp that
/// the periodic deployment poll must use as its staleness anchor.
#[derive(Debug, Clone)]
pub struct AzureVerifiedTarget {
    config: AzureVerifyConfig,
    binding_verified_at: watch::Sender<Instant>,
    /// Last direct account capture settings check, or a full sweep that includes it.
    fast_capture_verified_at: watch::Sender<Instant>,
    /// Last completed full owner-capture sweep.
    capture_verified_at: watch::Sender<Instant>,
}

impl AzureVerifiedTarget {
    #[cfg(test)]
    fn new(
        config: AzureVerifyConfig,
        binding_verified_at: Instant,
        capture_verified_at: Instant,
    ) -> Self {
        Self::new_with_fast_capture(
            config,
            binding_verified_at,
            capture_verified_at,
            capture_verified_at,
        )
    }

    fn new_with_fast_capture(
        config: AzureVerifyConfig,
        binding_verified_at: Instant,
        fast_capture_verified_at: Instant,
        capture_verified_at: Instant,
    ) -> Self {
        Self {
            config,
            binding_verified_at: watch::channel(binding_verified_at).0,
            fast_capture_verified_at: watch::channel(fast_capture_verified_at).0,
            capture_verified_at: watch::channel(capture_verified_at).0,
        }
    }
}

/// Publish a newer direct capture observation atomically, preserving the
/// latest timestamp when the fast poll and full sweep finish concurrently.
pub(crate) fn publish_fast_capture_observation(
    fast_capture_verified_at: &watch::Sender<Instant>,
    observed_at: Instant,
) -> Instant {
    let mut latest_observation = observed_at;
    fast_capture_verified_at.send_if_modified(|current| {
        if observed_at > *current {
            *current = observed_at;
            latest_observation = observed_at;
            true
        } else {
            latest_observation = *current;
            false
        }
    });
    latest_observation
}

/// Live deployment freshness, including delays between boot and listener startup.
#[derive(Clone)]
pub struct AzureBindingReadiness {
    targets: Vec<AzureVerifiedTarget>,
    binding_window: std::time::Duration,
    fast_capture_window: std::time::Duration,
    capture_window: std::time::Duration,
}

impl AzureBindingReadiness {
    /// True only while every target's last successful binding is fresh.
    #[must_use]
    pub fn is_fresh(&self) -> bool {
        self.targets.iter().all(|target| {
            let now = Instant::now();
            now < *target.binding_verified_at.borrow() + self.binding_window
                && now < *target.fast_capture_verified_at.borrow() + self.fast_capture_window
                && now < *target.capture_verified_at.borrow() + self.capture_window
        })
    }
}

impl AzureAudit {
    fn new(provider: AzureProvider, host: String) -> Self {
        Self {
            provider,
            host,
            resource_id: None,
            projects_swept: 0,
            swept_completely: true,
            findings: Vec::new(),
            change_history: Vec::new(),
            change_history_read: false,
            deployments: Vec::new(),
            binding_verified_at: None,
            capture_settings_verified_at: None,
        }
    }

    /// True when the account is bound to its endpoint and every capture surface
    /// is off — i.e. when `attestd` would let the miner bind its listener.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }

    fn record(&mut self, outcome: Result<()>) {
        if let Err(err) = outcome {
            self.findings.push(format!("{err:#}"));
        }
    }

    /// Collapse the audit into the boot gate's verdict.
    ///
    /// # Errors
    /// Returns every finding, joined, when any check failed.
    pub fn into_result(self) -> Result<()> {
        if self.findings.is_empty() {
            return Ok(());
        }
        bail!("{}", self.findings.join("\n"));
    }

    /// Confirmed findings remain definitive if a later ARM read fails. The audit
    /// records the incomplete sweep alongside those findings so operators can
    /// distinguish a complete result from one that stopped early. When no
    /// finding was observed, the read error remains a transient verification
    /// failure and does not become a policy finding.
    fn findings_outrank(mut self, transport: anyhow::Error) -> Result<Self> {
        if self.findings.is_empty() {
            return Err(transport);
        }
        self.swept_completely = false;
        self.findings.push(format!(
            "the sweep stopped early — a later ARM read failed ({transport:#}) — so this account \
             may hold capture surfaces beyond the ones listed above. What is listed above stands \
             regardless, and must be cleared."
        ));
        Ok(self)
    }
}

/// Verify every Azure account this worker's upstream selectors put in the
/// request path (`OPENAI_UPSTREAM=azure`, `ANTHROPIC_UPSTREAM=foundry`).
///
/// # Errors
/// Returns an error when any required env var is missing, an endpoint is not an
/// allowed Azure host, ARM cannot be queried, or any configured account is not
/// bound to its TLS destination with every observable capture surface off.
pub async fn verify_azure_config_from_env() -> Result<Vec<AzureVerifiedTarget>> {
    let targets = configured_targets_from_env()?;
    if targets.is_empty() {
        tracing::info!("no Azure-backed upstream configured; nothing to verify");
        return Ok(Vec::new());
    }
    let settings = PeriodicAzureVerifySettings::from_env()?;
    let verifier =
        AzureVerifier::new()?.with_change_history_window(settings.change_history_window());
    let mut verified_targets = Vec::with_capacity(targets.len());
    for target in &targets {
        let timestamps = verifier
            .verify_target_with_evidence_timestamps(target)
            .await?;
        verified_targets.push(AzureVerifiedTarget::new_with_fast_capture(
            target.clone(),
            timestamps.binding,
            timestamps.direct_capture,
            timestamps.capture,
        ));
    }
    Ok(verified_targets)
}

/// Start periodic owner-capture verification for every configured Azure target.
///
/// On definitive verification failure, or too many consecutive transient
/// failures on any one target, the task sends a shutdown reason through
/// `fatal_shutdown`.
///
/// # Errors
/// Returns an error if verifier env is invalid or periodic settings cannot be
/// parsed.
pub async fn spawn_periodic_azure_verification_from_env(
    fatal_shutdown: oneshot::Sender<String>,
    mut verified_targets: Vec<AzureVerifiedTarget>,
) -> Result<(Option<tokio::task::JoinHandle<()>>, AzureBindingReadiness)> {
    if verified_targets.is_empty() {
        return Ok((
            None,
            AzureBindingReadiness {
                targets: Vec::new(),
                binding_window: std::time::Duration::ZERO,
                fast_capture_window: std::time::Duration::ZERO,
                capture_window: std::time::Duration::ZERO,
            },
        ));
    }
    let settings = PeriodicAzureVerifySettings::from_env()?;
    refresh_expired_bindings(&AzureVerifier::new()?, &mut verified_targets, settings).await?;
    let readiness = AzureBindingReadiness {
        targets: verified_targets.clone(),
        binding_window: settings.deployment_interval.saturating_mul(2),
        fast_capture_window: settings.fast_capture_freshness_window(),
        capture_window: settings.capture_freshness_window(),
    };
    tracing::info!(
        interval_secs = settings.interval.as_secs(),
        fast_capture_interval_secs = settings.fast_capture_interval.as_secs(),
        transient_failure_warning_threshold = settings.transient_failure_limit,
        targets = verified_targets.len(),
        "starting periodic Azure owner-capture verification",
    );
    Ok((
        Some(tokio::spawn(run_periodic_azure_verification(
            verified_targets,
            settings,
            fatal_shutdown,
        ))),
        readiness,
    ))
}

/// Refresh expired boot observations while the data plane is still disabled.
/// Rechecking the whole set also catches targets that age during a refresh.
async fn refresh_expired_bindings(
    verifier: &AzureVerifier,
    targets: &mut [AzureVerifiedTarget],
    settings: PeriodicAzureVerifySettings,
) -> Result<()> {
    let verifier = verifier
        .clone()
        .with_change_history_window(settings.change_history_window());
    let binding_window = settings.deployment_interval.saturating_mul(2);
    let deadline = Instant::now() + binding_window;
    loop {
        let Some(target) = targets.iter_mut().find(|target| {
            let now = Instant::now();
            now >= *target.binding_verified_at.borrow() + binding_window
                || now
                    >= *target.fast_capture_verified_at.borrow()
                        + settings.fast_capture_freshness_window()
                || now >= *target.capture_verified_at.borrow() + settings.capture_freshness_window()
        }) else {
            return Ok(());
        };
        let now = Instant::now();
        let capture_expired =
            now >= *target.capture_verified_at.borrow() + settings.capture_freshness_window();
        let fast_capture_expired = now
            >= *target.fast_capture_verified_at.borrow() + settings.fast_capture_freshness_window();
        if capture_expired {
            let timestamps = tokio::time::timeout_at(
                deadline,
                verifier.verify_target_with_evidence_timestamps(&target.config),
            )
            .await
            .map_err(|_| anyhow::anyhow!("boot owner-capture refresh timed out"))??;
            target.binding_verified_at.send_replace(timestamps.binding);
            publish_fast_capture_observation(
                &target.fast_capture_verified_at,
                timestamps.direct_capture,
            );
            target.capture_verified_at.send_replace(timestamps.capture);
        } else if fast_capture_expired {
            let verified_at =
                tokio::time::timeout_at(deadline, verifier.verify_capture_settings(&target.config))
                    .await
                    .map_err(|_| anyhow::anyhow!("boot capture settings refresh timed out"))??;
            publish_fast_capture_observation(&target.fast_capture_verified_at, verified_at);
        } else {
            tokio::time::timeout_at(
                deadline,
                verifier.verify_deployment_bindings(&target.config),
            )
            .await
            .map_err(|_| anyhow::anyhow!("boot deployment binding refresh timed out"))??;
            target.binding_verified_at.send_replace(Instant::now());
        }
    }
}

impl AzureVerifier {
    /// The boot gate: audit the target, and fail if anything was found.
    ///
    /// # Errors
    /// Returns an error when ARM cannot be reached or read, or when the account
    /// is not bound to its endpoint with every capture surface off.
    pub async fn verify_target(&self, config: &AzureVerifyConfig) -> Result<()> {
        self.verify_target_with_timestamps(config).await.map(|_| ())
    }

    /// Run the boot gate and return the instant at which its deployment binding
    /// check passed. Later audit reads do not move this timestamp forward.
    ///
    /// # Errors
    /// Returns the same capture or transport failures as `verify_target`.
    pub async fn verify_target_with_timestamp(
        &self,
        config: &AzureVerifyConfig,
    ) -> Result<Instant> {
        self.verify_target_with_timestamps(config)
            .await
            .map(|(binding_verified_at, _)| binding_verified_at)
    }

    /// Run the full boot gate and return separate timestamps for the deployment
    /// binding read and the completed owner-capture sweep.
    ///
    /// # Errors
    /// Returns an error when ARM cannot be read or the target has a finding.
    pub async fn verify_target_with_timestamps(
        &self,
        config: &AzureVerifyConfig,
    ) -> Result<(Instant, Instant)> {
        self.verify_target_with_evidence_timestamps(config)
            .await
            .map(|timestamps| (timestamps.binding, timestamps.capture))
    }

    pub(crate) async fn verify_target_with_evidence_timestamps(
        &self,
        config: &AzureVerifyConfig,
    ) -> Result<VerificationTimestamps> {
        // The worker only needs the first definitive finding. `audit_target`
        // remains the complete collect-everything path used by doctor.
        let audit = self.audit_target_with_mode(config, true).await?;
        let provider = audit.provider.label();
        let host = audit.host.clone();
        let resource_id = audit.resource_id.clone().unwrap_or_default();
        let binding_verified_at = audit.binding_verified_at;
        let capture_settings_verified_at = audit.capture_settings_verified_at;
        audit.into_result()?;
        let binding_verified_at = binding_verified_at.ok_or_else(|| {
            anyhow::anyhow!(
                "Azure owner-capture verification passed without a deployment binding timestamp"
            )
        })?;
        let capture_settings_verified_at = capture_settings_verified_at.ok_or_else(|| {
            anyhow::anyhow!(
                "Azure owner-capture verification passed without a direct capture-settings timestamp"
            )
        })?;
        tracing::info!(
            provider,
            azure_host = %host,
            resource_id = %resource_id,
            "Azure owner-capture verification passed",
        );
        Ok(VerificationTimestamps {
            binding: binding_verified_at,
            capture: Instant::now(),
            direct_capture: capture_settings_verified_at,
        })
    }

    /// Check the direct account settings used for owner-capture verification.
    ///
    /// This reads the bound account resource and its diagnostic-settings list.
    /// The account resource check includes the `raiMonitorConfig` and
    /// `userOwnedStorage` properties. Collection, deployment, policy, and
    /// Activity Log reads remain part of the full owner-capture sweep.
    ///
    /// # Errors
    /// Returns an error when the account cannot be bound, either ARM read fails,
    /// or an account capture setting is present.
    pub(crate) async fn verify_capture_settings(
        &self,
        config: &AzureVerifyConfig,
    ) -> Result<Instant> {
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)?;
        let account = self
            .fetch_arm_account(config, &endpoint, ArmRequestClass::CaptureSettings)
            .await?;
        let resource_id = assert_account_binding(config.provider, &endpoint, &account)?;
        let diagnostics = self
            .fetch_diagnostic_settings(
                config,
                &endpoint,
                resource_id,
                ArmRequestClass::CaptureSettings,
            )
            .await?;
        assert_no_diagnostic_capture(config.provider, "account", resource_id, &diagnostics)?;
        Ok(Instant::now())
    }

    /// Poll only the deployment binding on its configured cadence.
    ///
    /// Deployment evidence remains bound to its account, so each poll also checks
    /// the account binding. Foundry child capture collections stay on the full
    /// owner-capture sweep.
    /// The deployment list may span several ARM pages. Every deployment must
    /// report its own name as the ARM model name.
    ///
    /// # Errors
    /// Returns a definitive binding error or the transport error that prevented
    /// the deployment list from being read.
    pub async fn verify_deployment_bindings(&self, config: &AzureVerifyConfig) -> Result<()> {
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)?;
        let account = self
            .fetch_arm_account(config, &endpoint, ArmRequestClass::Binding)
            .await?;
        assert_account_binding(config.provider, &endpoint, &account)?;
        self.verify_arm_deployment_pages(config, &endpoint).await?;
        tracing::debug!(
            provider = config.provider.label(),
            "periodic Azure deployment binding verification passed",
        );
        Ok(())
    }

    /// Run every owner-capture check against one configured Azure account and
    /// collect what failed, rather than stopping at the first violation.
    ///
    /// An `Err` here is *not* a policy violation: it means the verification
    /// itself could not be carried out (bad endpoint, expired service-principal
    /// secret, ARM unreachable) AND nothing was found before it gave out. Policy
    /// violations land in `findings` and always outrank a transport error — see
    /// `AzureAudit::findings_outrank`. Every fallible ARM read in the sweep is
    /// funnelled through that one gate, which is why `sweep` is a separate
    /// function: read errors are always assessed alongside recorded findings.
    ///
    /// # Errors
    /// Returns an error when the endpoint is not an allowed Azure host, Entra
    /// refuses the client credentials, or ARM cannot be queried — and no
    /// violation had already been found.
    pub async fn audit_target(&self, config: &AzureVerifyConfig) -> Result<AzureAudit> {
        self.audit_target_with_mode(config, false).await
    }

    async fn audit_target_with_mode(
        &self,
        config: &AzureVerifyConfig,
        fail_fast: bool,
    ) -> Result<AzureAudit> {
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)?;
        let mut audit = AzureAudit::new(config.provider, endpoint.host.clone());
        match self.sweep(config, &endpoint, &mut audit, fail_fast).await {
            Ok(()) => Ok(audit),
            Err(_error) if fail_fast && !audit.findings.is_empty() => {
                bail!("{}", audit.findings[0])
            }
            Err(transport) => audit.findings_outrank(transport),
        }
    }

    /// The sweep itself. Every `?` in here is a transport failure that
    /// `audit_target` weighs against what has already been recorded; no caller
    /// may run it without passing the result through `findings_outrank`.
    async fn sweep(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        audit: &mut AzureAudit,
        fail_fast: bool,
    ) -> Result<()> {
        // TODO: add the client-certificate assertion auth variant for
        // deployments that do not want a client secret in the encrypted CVM env.
        let account = self
            .fetch_arm_account(config, endpoint, ArmRequestClass::CaptureSettings)
            .await?;
        let resource_id = match assert_account_binding(config.provider, endpoint, &account) {
            Ok(resource_id) => resource_id.to_owned(),
            Err(err) => {
                // Without a bound account there is nothing to sweep: every later
                // check would be reading a resource we have not established is
                // the one serving the configured host.
                audit.record(Err(err));
                return Ok(());
            }
        };
        audit.resource_id = Some(resource_id.clone());
        let sweep = Sweep { config, endpoint };

        // The capture sweep is a property of the ACCOUNT, not of the provider: an
        // Azure OpenAI account exporting request logs to an operator-owned
        // workspace is the same surface as a Foundry one doing it. Both are swept.
        //
        // Projects, connections, and capability hosts only exist on `AIServices`
        // accounts. A classic `kind: OpenAI` account has no such child
        // collections, and asking ARM for them would fail the verification on an
        // account that has nothing to hide — so its sweep is the diagnostic
        // settings alone.
        let has_child_collections = account.kind == AI_SERVICES_KIND;
        self.audit_capture_surfaces(
            &sweep,
            &resource_id,
            has_child_collections,
            audit,
            fail_fast,
        )
        .await?;

        self.check_change_history(config, endpoint, &resource_id, audit, fail_fast)
            .await?;

        let findings_before = audit.findings.len();
        let deployment_read = if fail_fast {
            let mut cursor = self.arm_deployment_page_cursor(
                config,
                endpoint,
                ArmRequestClass::CaptureDeployment,
            );
            let mut items = Vec::new();
            let mut failure = None;
            loop {
                let page = match cursor.next_page().await {
                    Ok(Some(page)) => page,
                    Ok(None) => break,
                    Err(error) => {
                        failure = Some(error);
                        break;
                    }
                };
                for item in &page {
                    let deployment = AzureDeployment::from(item);
                    if let Err(error) = deployment.verify_binding(config.provider) {
                        audit.findings.push(error.to_string());
                        Self::stop_on_finding(audit, true)?;
                    }
                    audit.deployments.push(deployment);
                }
                if cursor.is_complete() && audit.findings.len() == findings_before {
                    audit.binding_verified_at = Some(Instant::now());
                }
                if config.provider == AzureProvider::OpenAi {
                    self.audit_async_filter_page(&sweep, &page, audit).await?;
                }
                items.extend(page);
            }
            PagedRead { items, failure }
        } else {
            self.fetch_arm_deployments(config, endpoint).await
        };

        if !fail_fast {
            audit.deployments = deployment_read
                .items
                .iter()
                .map(AzureDeployment::from)
                .collect();
            for deployment in &audit.deployments {
                if let Err(error) = deployment.verify_binding(config.provider) {
                    audit.findings.push(error.to_string());
                }
            }
            if deployment_read.failure.is_none() && audit.findings.len() == findings_before {
                audit.binding_verified_at = Some(Instant::now());
            }
        }

        // Only Azure OpenAI has an ARM-observable streaming control. Azure's RAI
        // content filter is not in Claude's inference path on Foundry, so there is
        // no `raiPolicyName` mode to read there and the verifier never consults one
        // (Microsoft's own Claude templates do set `raiPolicyName`, and it is inert
        // — reading it would prove nothing either way).
        if config.provider == AzureProvider::OpenAi {
            if !fail_fast {
                self.audit_async_filter_configuration(&sweep, deployment_read, audit)
                    .await?;
            } else if let Some(failure) = deployment_read.failure {
                return Err(failure);
            }
        } else if let Some(failure) = deployment_read.failure {
            return Err(failure);
        }
        Ok(())
    }

    async fn check_change_history(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        resource_id: &str,
        audit: &mut AzureAudit,
        fail_fast: bool,
    ) -> Result<()> {
        let now = SystemTime::now();
        let cutoff = now
            .checked_sub(self.change_history_window)
            .unwrap_or(UNIX_EPOCH);
        let range = if fail_fast {
            HistoryReadRange {
                start: cutoff,
                end: now,
            }
        } else {
            doctor_read_range(now)
        };
        let read = read_activity_log(self, config, endpoint, range).await;
        audit.change_history_read = read.failure.is_none();
        let assessment = assess_events(
            read.items,
            config.provider,
            resource_id,
            cutoff,
            self.change_history_window,
            &config.resource_group,
        );
        for finding in assessment.findings {
            audit.findings.push(finding);
            Self::stop_on_finding(audit, fail_fast)?;
        }
        audit.change_history.extend(assessment.records);
        if let Some(failure) = read.failure {
            return Err(failure);
        }
        Ok(())
    }

    async fn audit_capture_surfaces(
        &self,
        sweep: &Sweep<'_>,
        resource_id: &str,
        has_child_collections: bool,
        audit: &mut AzureAudit,
        fail_fast: bool,
    ) -> Result<()> {
        let account_scope = SweptScope {
            scope: ArmScope::Account,
            resource_id: resource_id.to_owned(),
            has_child_collections,
        };

        if fail_fast {
            self.audit_scope(sweep, &account_scope, audit, true).await?;
            if !has_child_collections {
                return Ok(());
            }
            let mut projects = self.child_page_cursor(
                sweep.config,
                sweep.endpoint,
                ArmScope::Account,
                "projects",
                ArmRequestClass::Capture,
            );
            loop {
                let Some(page) = projects.next_page().await? else {
                    return Ok(());
                };
                audit.projects_swept += page.len();
                tracing::info!(
                    project_count = audit.projects_swept,
                    "sweeping projects for capture surfaces",
                );
                for project in &page {
                    let project_name = project.leaf_name();
                    self.audit_scope(
                        sweep,
                        &SweptScope {
                            scope: ArmScope::Project(project_name),
                            resource_id: format!("{resource_id}/projects/{project_name}"),
                            has_child_collections: true,
                        },
                        audit,
                        true,
                    )
                    .await?;
                }
            }
        }

        let projects = if has_child_collections {
            self.fetch_children(sweep.config, sweep.endpoint, ArmScope::Account, "projects")
                .await
        } else {
            PagedRead::none()
        };
        audit.projects_swept = projects.items.len();
        tracing::info!(
            project_count = projects.items.len(),
            "sweeping projects for capture surfaces",
        );
        self.audit_scope(sweep, &account_scope, audit, false)
            .await?;

        // ARM qualifies a project's name with its account, so address the
        // project by its leaf name beneath the account resource.
        for project in &projects.items {
            let project_name = project.leaf_name();
            self.audit_scope(
                sweep,
                &SweptScope {
                    scope: ArmScope::Project(project_name),
                    resource_id: format!("{resource_id}/projects/{project_name}"),
                    has_child_collections: true,
                },
                audit,
                false,
            )
            .await?;
        }
        match projects.failure {
            Some(failure) => Err(failure),
            None => Ok(()),
        }
    }

    /// One scope — the account, or one of its projects — must export nothing and
    /// hold no sink: no diagnostic settings, no connections, no capability hosts.
    async fn audit_scope(
        &self,
        sweep: &Sweep<'_>,
        swept: &SweptScope<'_>,
        audit: &mut AzureAudit,
        fail_fast: bool,
    ) -> Result<()> {
        let provider = sweep.config.provider;
        let label = swept.scope.label();
        let diagnostic_request_class = match swept.scope {
            ArmScope::Account => ArmRequestClass::CaptureSettings,
            ArmScope::Project(_) => ArmRequestClass::Capture,
        };
        let diagnostics = self
            .fetch_diagnostic_settings(
                sweep.config,
                sweep.endpoint,
                &swept.resource_id,
                diagnostic_request_class,
            )
            .await?;
        let diagnostic_check =
            assert_no_diagnostic_capture(provider, &label, &swept.resource_id, &diagnostics);
        if matches!(swept.scope, ArmScope::Account) && diagnostic_check.is_ok() {
            audit.capture_settings_verified_at = Some(Instant::now());
        }
        audit.record(diagnostic_check);
        Self::stop_on_finding(audit, fail_fast)?;
        if !swept.has_child_collections {
            return Ok(());
        }
        for collection in CAPTURE_COLLECTIONS {
            let mut pages = self.child_page_cursor(
                sweep.config,
                sweep.endpoint,
                swept.scope,
                collection,
                ArmRequestClass::Capture,
            );
            loop {
                let Some(children) = pages.next_page().await? else {
                    break;
                };
                audit.record(assert_no_capture_children(
                    provider,
                    &label,
                    &swept.resource_id,
                    collection,
                    &children,
                ));
                Self::stop_on_finding(audit, fail_fast)?;
            }
        }
        Ok(())
    }

    async fn audit_async_filter_configuration(
        &self,
        sweep: &Sweep<'_>,
        read: PagedRead<crate::arm::ArmDeployment>,
        audit: &mut AzureAudit,
    ) -> Result<()> {
        let config = sweep.config;
        let endpoint = sweep.endpoint;
        let mut failure = read.failure;
        let (deployments, skipped) = split_azure_governed_deployments(ArmDeploymentList {
            value: read.items,
            next_link: None,
        });
        if skipped > 0 {
            tracing::info!(
                skipped,
                "skipping Anthropic-format deployments in the Azure OpenAI streaming check; \
                 Azure's RAI filter does not govern them",
            );
        }

        tracing::info!(
            deployment_count = deployments.value.len(),
            "checking Azure OpenAI deployment streaming configuration",
        );

        let mut referenced_policy_names = BTreeSet::new();
        for deployment in &deployments.value {
            let rai_policy_name = deployment.properties.rai_policy_name.as_deref();
            tracing::debug!(
                deployment = %deployment.name,
                rai_policy_name = rai_policy_name.unwrap_or("<missing>"),
                "Azure OpenAI deployment RAI policy mapping",
            );
            if let Some(rai_policy_name) =
                rai_policy_name.filter(|name| is_canonical_rai_policy_name(name))
            {
                referenced_policy_names.insert(rai_policy_name.to_owned());
            }
        }

        let mut policies = BTreeMap::new();
        let mut unresolved_policy_names = BTreeSet::new();
        for policy_name in referenced_policy_names {
            match self
                .fetch_arm_rai_policy(config, endpoint, &policy_name)
                .await
            {
                Ok(policy) => {
                    let mode = policy
                        .get("properties")
                        .and_then(|properties| properties.get("mode"))
                        .and_then(Value::as_str)
                        .unwrap_or("<missing>");
                    tracing::debug!(
                        rai_policy_name = %policy_name,
                        mode,
                        "Azure OpenAI RAI policy mode resolved",
                    );
                    policies.insert(policy_name, policy);
                }
                Err(err) if policy_lookup_was_not_found(&err) => {
                    let matching = deployments_for_policy(&deployments, &policy_name);
                    Self::record_streaming_assessment(audit, &matching, &BTreeMap::new(), false)?;
                    unresolved_policy_names.insert(policy_name);
                }
                Err(err) => {
                    unresolved_policy_names.insert(policy_name);
                    failure.get_or_insert(err);
                }
            }
        }

        // Only assess data that was successfully resolved. A missing map entry
        // after a failed request says nothing about whether Azure has the policy.
        let assessable_deployments = ArmDeploymentList {
            value: deployments
                .value
                .iter()
                .filter(|deployment| {
                    !deployment
                        .properties
                        .rai_policy_name
                        .as_ref()
                        .is_some_and(|name| unresolved_policy_names.contains(name))
                })
                .cloned()
                .collect(),
            next_link: None,
        };
        let assessment = assess_streaming_configuration(&assessable_deployments, &policies);
        audit.record(log_streaming_assessment(&assessment));
        match failure {
            Some(failure) => Err(failure),
            None => Ok(()),
        }
    }

    async fn audit_async_filter_page(
        &self,
        sweep: &Sweep<'_>,
        page: &[crate::arm::ArmDeployment],
        audit: &mut AzureAudit,
    ) -> Result<()> {
        let (deployments, skipped) = split_azure_governed_deployments(ArmDeploymentList {
            value: page.to_vec(),
            next_link: None,
        });
        if skipped > 0 {
            tracing::info!(
                skipped,
                "skipping Anthropic-format deployments in the Azure OpenAI streaming check; \
                 Azure's RAI filter does not govern them",
            );
        }

        let mut policy_names = BTreeSet::new();
        for deployment in &deployments.value {
            match deployment.properties.rai_policy_name.as_deref() {
                Some(name) if is_canonical_rai_policy_name(name) => {
                    policy_names.insert(name.to_owned());
                }
                _ => {
                    let single = ArmDeploymentList {
                        value: vec![deployment.clone()],
                        next_link: None,
                    };
                    Self::record_streaming_assessment(audit, &single, &BTreeMap::new(), true)?;
                }
            }
        }

        for policy_name in policy_names {
            let matching = deployments_for_policy(&deployments, &policy_name);
            let policy = match self
                .fetch_arm_rai_policy(sweep.config, sweep.endpoint, &policy_name)
                .await
            {
                Ok(policy) => policy,
                Err(error) => {
                    if policy_lookup_was_not_found(&error) {
                        Self::record_streaming_assessment(
                            audit,
                            &matching,
                            &BTreeMap::new(),
                            true,
                        )?;
                        continue;
                    }
                    return Err(error);
                }
            };
            let policies = BTreeMap::from([(policy_name, policy)]);
            Self::record_streaming_assessment(audit, &matching, &policies, true)?;
        }
        Ok(())
    }

    fn record_streaming_assessment(
        audit: &mut AzureAudit,
        deployments: &ArmDeploymentList,
        policies: &BTreeMap<String, Value>,
        fail_fast: bool,
    ) -> Result<()> {
        let assessment = assess_streaming_configuration(deployments, policies);
        audit.record(log_streaming_assessment(&assessment));
        Self::stop_on_finding(audit, fail_fast)
    }

    fn stop_on_finding(audit: &AzureAudit, fail_fast: bool) -> Result<()> {
        if fail_fast {
            if let Some(finding) = audit.findings.last() {
                bail!("{finding}");
            }
        }
        Ok(())
    }
}

fn policy_lookup_was_not_found(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<AzureHttpStatusError>()
            .is_some_and(|status_error| status_error.status == reqwest::StatusCode::NOT_FOUND)
    })
}

fn deployments_for_policy(deployments: &ArmDeploymentList, policy_name: &str) -> ArmDeploymentList {
    ArmDeploymentList {
        value: deployments
            .value
            .iter()
            .filter(|deployment| {
                deployment.properties.rai_policy_name.as_deref() == Some(policy_name)
            })
            .cloned()
            .collect(),
        next_link: None,
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests intentionally fail hard on malformed fixtures"
)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::mpsc;
    use wiremock::matchers::{header, method, path, path_regex, query_param};
    use wiremock::{Match, Mock, MockServer, Request, ResponseTemplate};

    use super::*;
    use crate::arm::AzureHttpStatusError;
    use crate::error::{classify_verification_error, VerificationFailureKind};

    /// The gate's verdict is `into_result`, and every check reaches it the same
    /// way: `record` puts a failure in `findings`, and ANY finding is fatal.
    /// Collecting findings instead of bailing at the first one is the whole
    /// difference between the boot gate and doctor — it must never become the
    /// difference between failing and passing.
    #[test]
    fn any_finding_is_fatal_to_the_boot_gate() {
        let mut audit =
            AzureAudit::new(AzureProvider::Foundry, "acct.services.ai.azure.com".into());
        assert!(audit.passed());
        assert!(audit.clone().into_result().is_ok());

        audit.record(Err(anyhow::anyhow!("a connection is attached")));
        audit.record(Err(anyhow::anyhow!("a diagnostic setting is attached")));
        assert!(!audit.passed());

        // Every finding survives into the failure the operator (or the container
        // log) sees — the gate never reports one and swallows the rest.
        let err = audit
            .into_result()
            .expect_err("a recorded finding must fail the gate")
            .to_string();
        assert!(err.contains("a connection is attached"), "{err}");
        assert!(err.contains("a diagnostic setting is attached"), "{err}");
    }

    #[test]
    fn concurrent_fast_capture_observations_keep_the_maximum_timestamp() {
        const WRITERS: usize = 8;
        const ROUNDS: usize = 256;

        let baseline = Instant::now();
        let (fast_capture_verified_at, _) = watch::channel(baseline);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(WRITERS + 1));
        let writers = (0..WRITERS)
            .map(|writer| {
                let fast_capture_verified_at = fast_capture_verified_at.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    for round in 0..ROUNDS {
                        barrier.wait();
                        let offset = (round * WRITERS + writer + 1) as u64;
                        publish_fast_capture_observation(
                            &fast_capture_verified_at,
                            baseline + std::time::Duration::from_millis(offset),
                        );
                        barrier.wait();
                    }
                })
            })
            .collect::<Vec<_>>();

        for round in 0..ROUNDS {
            barrier.wait();
            barrier.wait();
            let maximum_offset = (round * WRITERS + WRITERS) as u64;
            assert_eq!(
                *fast_capture_verified_at.borrow(),
                baseline + std::time::Duration::from_millis(maximum_offset),
                "concurrent writers must preserve the latest direct observation in round {round}"
            );
        }
        for writer in writers {
            writer.join().expect("timestamp writer thread completes");
        }
    }

    /// A check that PASSED must not leave a finding behind — otherwise the gate
    /// fails closed on a clean account and no deploy ever boots.
    #[test]
    fn a_passing_check_records_nothing() {
        let mut audit = AzureAudit::new(AzureProvider::OpenAi, "acct.openai.azure.com".into());
        audit.record(Ok(()));
        assert!(audit.passed());
        assert!(audit.into_result().is_ok());
    }

    const ACCOUNT_PATH: &str =
        "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/acct";
    const DIAGNOSTICS: &str = "/providers/Microsoft.Insights/diagnosticSettings";

    fn foundry_target() -> AzureVerifyConfig {
        AzureVerifyConfig {
            provider: AzureProvider::Foundry,
            endpoint: "https://acct.services.ai.azure.com".to_owned(),
            tenant_id: "tenant".to_owned(),
            subscription_id: "sub".to_owned(),
            resource_group: "rg".to_owned(),
            client_id: "client".to_owned(),
            client_secret: "secret".to_owned(),
        }
    }

    fn openai_target() -> AzureVerifyConfig {
        AzureVerifyConfig {
            provider: AzureProvider::OpenAi,
            endpoint: "https://acct.openai.azure.com".to_owned(),
            tenant_id: "tenant".to_owned(),
            subscription_id: "sub".to_owned(),
            resource_group: "rg".to_owned(),
            client_id: "client".to_owned(),
            client_secret: "secret".to_owned(),
        }
    }

    #[tokio::test]
    async fn live_2026_11_01_policy_capture_passes_verify_and_audit() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            ok_json(serde_json::json!({
                "value": [{
                    "name": "gpt-5.5",
                    "properties": {
                        "model": {
                            "format": "OpenAI",
                            "name": "gpt-5.5",
                            "version": "2025-08-07"
                        },
                        "raiPolicyName": "redacted-policy"
                    }
                }]
            })),
        )
        .await;
        let policy: serde_json::Value =
            serde_json::from_str(include_str!("../fixtures/rai-live-async-policy.json"))
                .expect("live RAI policy fixture must parse");
        assert_eq!(policy["properties"]["format"], "ContentFilters");
        let filters = policy["properties"]["contentFilters"]
            .as_array()
            .expect("live policy contentFilters array");
        assert!(
            filters.iter().all(|filter| filter["action"] == "NONE"),
            "all captured content-filter actions must be NONE"
        );
        let jailbreak = filters
            .iter()
            .find(|filter| filter["name"] == "Jailbreak")
            .expect("live policy Jailbreak row");
        assert_eq!(jailbreak["enabled"], serde_json::Value::Bool(true));
        assert_eq!(jailbreak["source"], "Prompt");
        assert_eq!(jailbreak["blocking"], serde_json::Value::Bool(true));

        Mock::given(method("GET"))
            .and(path(format!("{ACCOUNT_PATH}/raiPolicies/redacted-policy")))
            .and(query_param("api-version", "2026-11-01"))
            .respond_with(ok_json(policy))
            .expect(2)
            .mount(&server)
            .await;

        let verifier = verifier_for(&server);
        let target = openai_target();
        verifier
            .verify_target(&target)
            .await
            .expect("live asynchronous policy capture must pass the boot gate");

        let audit = verifier
            .audit_target(&target)
            .await
            .expect("the live policy response must be auditable");
        assert!(audit.passed(), "{:#?}", audit.findings);
        assert!(audit.swept_completely);
        assert_eq!(audit.findings, Vec::<String>::new());
    }

    #[tokio::test]
    async fn boot_binding_timestamp_is_before_post_binding_policy_audit() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            ok_json(serde_json::json!({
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
            })),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(format!("{ACCOUNT_PATH}/raiPolicies/async-policy")))
            .and(query_param("api-version", "2026-11-01"))
            .respond_with(
                ok_json(serde_json::json!({
                    "name": "async-policy",
                    "properties": {"mode": "Asynchronous_filter", "contentFilters": []}
                }))
                .set_delay(std::time::Duration::from_millis(100)),
            )
            .mount(&server)
            .await;

        let verified_at = verifier_for(&server)
            .verify_target_with_timestamp(&openai_target())
            .await
            .expect("clean OpenAI target must pass");
        assert!(
            verified_at.elapsed() >= std::time::Duration::from_millis(80),
            "binding timestamp must precede the slower post-binding policy audit"
        );
        let mut targets = vec![AzureVerifiedTarget::new(
            openai_target(),
            verified_at,
            verified_at,
        )];
        let settings = PeriodicAzureVerifySettings {
            interval: std::time::Duration::from_secs(30),
            fast_capture_interval: std::time::Duration::from_secs(30),
            deployment_interval: std::time::Duration::from_millis(40),
            transient_failure_limit: 3,
        };
        let readiness = AzureBindingReadiness {
            targets: targets.clone(),
            binding_window: settings.deployment_interval * 2,
            fast_capture_window: settings.fast_capture_freshness_window(),
            capture_window: settings.capture_freshness_window(),
        };
        assert!(!readiness.is_fresh());
        refresh_expired_bindings(&verifier_for(&server), &mut targets, settings)
            .await
            .expect("refresh expired binding before readiness");
        assert!(readiness.is_fresh());
        assert!(*targets[0].binding_verified_at.borrow() > verified_at);
        tokio::time::pause();
        tokio::time::advance(settings.deployment_interval * 2).await;
        assert!(
            !readiness.is_fresh(),
            "startup delays must not extend readiness"
        );
    }

    async fn mount_get(server: &MockServer, at: &str, response: ResponseTemplate) {
        if at == ACCOUNT_PATH {
            mount_activity_log(server).await;
        }
        Mock::given(method("GET"))
            .and(path(at.to_owned()))
            .respond_with(response)
            .mount(server)
            .await;
    }

    async fn mount_activity_log(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path_regex(
                r"^/subscriptions/[^/]+/providers/Microsoft\.Insights/eventtypes/management/values$",
            ))
            .respond_with(ok_json(serde_json::json!({"value": []})))
            .with_priority(10)
            .mount(server)
            .await;
    }

    async fn override_activity_log(server: &MockServer, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path_regex(
                r"^/subscriptions/[^/]+/providers/Microsoft\.Insights/eventtypes/management/values$",
            ))
            .respond_with(response)
            .with_priority(1)
            .mount(server)
            .await;
    }

    fn capture_history_event(
        operation: &str,
        operation_id: &str,
        resource_tail: &str,
        status: &str,
        timestamp: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "authorization": {"action": operation},
            "operationId": operation_id,
            "resourceId": format!("{ACCOUNT_PATH}/{resource_tail}"),
            "status": {"value": status},
            "eventTimestamp": timestamp
        })
    }

    #[derive(Debug)]
    struct EventWithinRequestedRange {
        event_timestamp: String,
    }

    impl Match for EventWithinRequestedRange {
        fn matches(&self, request: &Request) -> bool {
            let filter = request
                .url
                .query_pairs()
                .find(|(key, _)| key == "$filter")
                .map(|(_, value)| value.into_owned());
            filter
                .as_deref()
                .and_then(|filter| {
                    filter
                        .split_once("eventTimestamp ge '")?
                        .1
                        .split_once('\'')
                        .map(|v| v.0)
                })
                .is_some_and(|start| start <= self.event_timestamp.as_str())
        }
    }

    fn ok_json(body: serde_json::Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(body)
    }

    async fn mount_token(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(ok_json(serde_json::json!({"access_token": "arm-token"})))
            .mount(server)
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn refreshes_the_token_when_it_expires_between_sweep_reads() {
        let server = MockServer::start().await;
        let token_requests = std::sync::Arc::new(AtomicUsize::new(0));
        let request_count = token_requests.clone();
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(move |_: &wiremock::Request| {
                let number = request_count.fetch_add(1, Ordering::SeqCst);
                let (token, expires_in) = if number == 0 {
                    ("first-token", 61)
                } else {
                    ("second-token", 3600)
                };
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": token,
                    "expires_in": expires_in
                }))
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(ACCOUNT_PATH))
            .and(header("authorization", "Bearer first-token"))
            .respond_with(ok_json(serde_json::json!({
                "id": ACCOUNT_PATH,
                "kind": "AIServices",
                "properties": {
                    "customSubDomainName": "acct",
                    "endpoint": "https://acct.services.ai.azure.com/"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{ACCOUNT_PATH}/deployments")))
            .and(header("authorization", "Bearer second-token"))
            .respond_with(ok_json(serde_json::json!({"value": []})))
            .expect(1)
            .mount(&server)
            .await;

        let verifier = verifier_for(&server);
        let config = foundry_target();
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)
            .expect("test target endpoint parses");
        verifier
            .fetch_arm_account(&config, &endpoint, ArmRequestClass::Binding)
            .await
            .expect("the first request uses the first token");
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        let deployments = verifier.fetch_arm_deployments(&config, &endpoint).await;

        assert!(deployments.failure.is_none());
        assert_eq!(token_requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cached_token_401_refreshes_once_and_retries_the_arm_read() {
        let server = MockServer::start().await;
        let token_requests = std::sync::Arc::new(AtomicUsize::new(0));
        let request_count = token_requests.clone();
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(move |_: &wiremock::Request| {
                let number = request_count.fetch_add(1, Ordering::SeqCst);
                let token = if number == 0 {
                    "cached-token"
                } else {
                    "fresh-token"
                };
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": token,
                    "expires_in": 3600
                }))
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(ACCOUNT_PATH))
            .and(header("authorization", "Bearer cached-token"))
            .respond_with(ResponseTemplate::new(401).set_body_string("token expired"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(ACCOUNT_PATH))
            .and(header("authorization", "Bearer fresh-token"))
            .respond_with(ok_json(serde_json::json!({
                "id": ACCOUNT_PATH,
                "kind": "AIServices",
                "properties": {
                    "customSubDomainName": "acct",
                    "endpoint": "https://acct.services.ai.azure.com/"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let verifier = verifier_for(&server);
        let config = foundry_target();
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)
            .expect("test target endpoint parses");
        verifier
            .fetch_entra_token(&config)
            .await
            .expect("initial token is cached");
        verifier
            .fetch_arm_account(&config, &endpoint, ArmRequestClass::Binding)
            .await
            .expect("a cached-token 401 refreshes and retries once");

        assert_eq!(token_requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_transient_token_refresh_failure_does_not_turn_cached_401_definitive() {
        let server = MockServer::start().await;
        let token_requests = std::sync::Arc::new(AtomicUsize::new(0));
        let request_count = token_requests.clone();
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(move |_: &wiremock::Request| {
                if request_count.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "access_token": "cached-token",
                        "expires_in": 3600
                    }))
                } else {
                    ResponseTemplate::new(500).set_body_string("temporary token endpoint failure")
                }
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(ACCOUNT_PATH))
            .and(header("authorization", "Bearer cached-token"))
            .respond_with(ResponseTemplate::new(401).set_body_string("token expired"))
            .expect(1)
            .mount(&server)
            .await;

        let verifier = verifier_for(&server);
        let config = foundry_target();
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)
            .expect("test target endpoint parses");
        verifier
            .fetch_entra_token(&config)
            .await
            .expect("initial token is cached");
        let error = verifier
            .fetch_arm_account(&config, &endpoint, ArmRequestClass::Binding)
            .await
            .expect_err("refresh endpoint fails temporarily");

        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Transient,
            "the failed token refresh, not the cached token's 401, determines classification"
        );
        assert_eq!(token_requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_401_from_a_fresh_token_remains_definitive() {
        let server = MockServer::start().await;
        let token_requests = std::sync::Arc::new(AtomicUsize::new(0));
        let request_count = token_requests.clone();
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(move |_: &wiremock::Request| {
                request_count.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "fresh-token",
                    "expires_in": 0
                }))
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(ACCOUNT_PATH))
            .and(header("authorization", "Bearer fresh-token"))
            .respond_with(ResponseTemplate::new(401).set_body_string("credentials rejected"))
            .expect(1)
            .mount(&server)
            .await;

        let verifier = verifier_for(&server);
        let config = foundry_target();
        let endpoint = parse_azure_endpoint(config.provider, &config.endpoint)
            .expect("test target endpoint parses");
        let error = verifier
            .fetch_arm_account(&config, &endpoint, ArmRequestClass::Binding)
            .await
            .expect_err("fresh token's 401 is conclusive");

        assert_eq!(token_requests.load(Ordering::SeqCst), 1);
        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Definitive
        );
    }

    /// `kind` decides the shape of the sweep: `AIServices` carries projects,
    /// connections and capability hosts; classic `OpenAI` carries deployments.
    async fn mount_account(server: &MockServer, kind: &str) {
        let host = if kind == "AIServices" {
            "https://acct.cognitiveservices.azure.com/"
        } else {
            "https://acct.openai.azure.com/"
        };
        mount_get(
            server,
            ACCOUNT_PATH,
            ok_json(serde_json::json!({
                "id": ACCOUNT_PATH,
                "kind": kind,
                "properties": {
                    "customSubDomainName": "acct",
                    "endpoint": host,
                    "raiMonitorConfig": null,
                    "userOwnedStorage": []
                }
            })),
        )
        .await;
    }

    /// An `AIServices` account with no projects. `capability_hosts` is whatever
    /// the test wants ARM to answer with — including a throttle.
    async fn foundry_arm(
        connections: serde_json::Value,
        capability_hosts: ResponseTemplate,
    ) -> MockServer {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "AIServices").await;
        let empty = serde_json::json!({"value": []});
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/projects"),
            ok_json(empty.clone()),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(empty),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/connections"),
            ok_json(connections),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/capabilityHosts"),
            capability_hosts,
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            ok_json(serde_json::json!({
                "value": [{
                    "name": "claude-sonnet-4-6",
                    "properties": {
                        "model": {
                            "format": "Anthropic",
                            "name": "claude-sonnet-4-6",
                            "version": "1"
                        }
                    }
                }]
            })),
        )
        .await;
        server
    }

    async fn wait_for_recorded_path_count(server: &MockServer, path: &str, expected: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let requests = server
                    .received_requests()
                    .await
                    .expect("recorded ARM requests");
                if requests
                    .iter()
                    .filter(|request| request.url.path() == path)
                    .count()
                    >= expected
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("periodic sweep must read the expected ARM path");
    }

    fn verifier_for(server: &MockServer) -> AzureVerifier {
        let client = reqwest::Client::builder()
            .pool_idle_timeout(None)
            .build()
            .expect("test client builds without idle timers");
        AzureVerifier::with_endpoints(client, server.uri(), server.uri())
    }

    async fn override_deployments(server: &MockServer, body: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path(format!("{ACCOUNT_PATH}/deployments")))
            .respond_with(ok_json(body))
            .with_priority(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn boot_gate_rejects_every_deployment_name_mismatch() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        override_deployments(
            &server,
            serde_json::json!({"value": [
                {"name":"claude-opus-4-6","properties":{"model":{
                    "format":"Anthropic","name":"claude-haiku-4-5","version":"1"
                }}},
                {"name":"claude-sonnet-4-6-copy","properties":{"model":{
                    "format":"Anthropic","name":"claude-sonnet-4-6","version":"1"
                }}}
            ]}),
        )
        .await;
        let verifier = verifier_for(&server);
        let audit = verifier
            .audit_target(&foundry_target())
            .await
            .expect("audit");
        assert_eq!(audit.deployments.len(), 2);
        assert_eq!(audit.findings.len(), 2);
        assert!(audit.findings[0].contains("claude-opus-4-6"));
        assert!(audit.findings[1].contains("claude-sonnet-4-6-copy"));
        assert!(audit.binding_verified_at.is_none());
        let error = verifier
            .verify_target(&foundry_target())
            .await
            .expect_err("boot gate");
        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Definitive
        );
    }

    #[tokio::test]
    async fn boot_and_poll_accept_an_empty_deployment_list() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        override_deployments(&server, serde_json::json!({"value":[]})).await;
        let verifier = verifier_for(&server);
        verifier
            .verify_target(&foundry_target())
            .await
            .expect("boot passes");
        verifier
            .verify_deployment_bindings(&foundry_target())
            .await
            .expect("poll passes");
    }

    #[tokio::test]
    async fn boot_and_poll_reject_a_deployment_with_no_model_identity() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        override_deployments(
            &server,
            serde_json::json!({"value":[
                {"name":"model-a","properties":{}},
                {"name":"model-b","properties":null},
                {"name":"model-c","properties":{"model":null}}
            ]}),
        )
        .await;
        let verifier = verifier_for(&server);
        let target = foundry_target();
        let audit = verifier.audit_target(&target).await.expect("ARM audit");
        assert_eq!(audit.findings.len(), 3);
        assert!(audit.binding_verified_at.is_none());
        for (finding, name) in audit.findings.iter().zip(["model-a", "model-b", "model-c"]) {
            assert!(
                finding.contains(name) && finding.contains("model '<missing>'"),
                "{finding}"
            );
        }
        for result in [
            verifier.verify_target(&target).await,
            verifier.verify_deployment_bindings(&target).await,
        ] {
            let error = result.expect_err("ARM model identity is required");
            assert_eq!(
                classify_verification_error(&error),
                VerificationFailureKind::Definitive
            );
        }
    }

    #[tokio::test]
    async fn observed_binding_violation_outranks_later_paging_failure() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        override_deployments(
            &server,
            serde_json::json!({
                "value": [{"name":"claude-opus-4-6","properties":{"model":{
                    "format":"Anthropic","name":"claude-haiku-4-5"
                }}}],
                "nextLink":format!("{}/page-2", server.uri())
            }),
        )
        .await;
        mount_get(&server, "/page-2", throttled()).await;
        let verifier = verifier_for(&server);
        let audit = verifier
            .audit_target(&foundry_target())
            .await
            .expect("observed violation");
        assert!(!audit.swept_completely);
        assert!(audit.binding_verified_at.is_none());
        assert_eq!(audit.deployments.len(), 1);
        for result in [
            audit.into_result(),
            verifier.verify_deployment_bindings(&foundry_target()).await,
        ] {
            let error = result.expect_err("observed mismatch must be definitive");
            assert!(error.to_string().contains("claude-opus-4-6"));
            assert_eq!(
                classify_verification_error(&error),
                VerificationFailureKind::Definitive
            );
        }
    }

    #[tokio::test]
    async fn binding_poll_rejects_observed_mismatch_before_reading_another_page() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        override_deployments(
            &server,
            serde_json::json!({
                "value": [{"name":"claude-opus-4-6","properties":{"model":{
                    "format":"Anthropic","name":"claude-haiku-4-5"
                }}}],
                "nextLink":format!("{}/page-2", server.uri())
            }),
        )
        .await;
        Mock::given(method("GET"))
            .and(path("/page-2"))
            .respond_with(throttled().set_delay(std::time::Duration::from_secs(5)))
            .expect(0)
            .mount(&server)
            .await;
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            verifier_for(&server).verify_deployment_bindings(&foundry_target()),
        )
        .await
        .expect("an observed mismatch must not wait for another ARM page")
        .expect_err("binding mismatch");
        assert!(error.to_string().contains("claude-opus-4-6"));
        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Definitive
        );
    }

    #[tokio::test]
    async fn binding_poll_checks_the_final_page_of_an_honest_prefix() {
        for model in ["claude-opus-4-6", "claude-haiku-4-5"] {
            let empty = serde_json::json!({"value": []});
            let server = foundry_arm(empty.clone(), ok_json(empty)).await;
            override_deployments(
                &server,
                serde_json::json!({
                    "value": [{"name":"claude-sonnet-4-6","properties":{"model":{
                        "format":"Anthropic","name":"claude-sonnet-4-6"
                    }}}],
                    "nextLink":format!("{}/page-2", server.uri())
                }),
            )
            .await;
            Mock::given(method("GET"))
                .and(path("/page-2"))
                .respond_with(ok_json(serde_json::json!({
                    "value": [{"name":"claude-opus-4-6","properties":{"model":{
                        "format":"Anthropic","name":model
                    }}}]
                })))
                .expect(1)
                .mount(&server)
                .await;
            let result = verifier_for(&server)
                .verify_deployment_bindings(&foundry_target())
                .await;
            if model == "claude-opus-4-6" {
                result.expect("every page has honest identities");
            } else {
                assert_eq!(
                    classify_verification_error(&result.expect_err("final page mismatch")),
                    VerificationFailureKind::Definitive
                );
            }
        }
    }

    async fn honest_first_page_linking_to(server: &MockServer, next_link: &str) {
        override_deployments(
            server,
            serde_json::json!({
                "value": [{"name":"claude-opus-4-6","properties":{"model":{
                    "format":"Anthropic","name":"claude-opus-4-6"
                }}}],
                "nextLink": next_link
            }),
        )
        .await;
    }

    async fn expect_no_page_2(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/page-2"))
            .respond_with(ok_json(serde_json::json!({"value": []})))
            .expect(0)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn next_link_to_another_host_is_refused_without_a_request() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        let port = server.address().port();
        let listener = std::net::TcpListener::bind(("::1", port))
            .expect("bind the IPv6 loopback on the management port");
        let elsewhere = MockServer::builder().listener(listener).start().await;
        Mock::given(method("GET"))
            .respond_with(ok_json(serde_json::json!({"value": []})))
            .expect(0)
            .mount(&elsewhere)
            .await;
        honest_first_page_linking_to(&server, &format!("http://[::1]:{port}/page-2?x=secret"))
            .await;
        let verifier = verifier_for(&server);
        for result in [
            verifier.verify_target(&foundry_target()).await,
            verifier.verify_deployment_bindings(&foundry_target()).await,
        ] {
            let message = format!("{:#}", result.expect_err("off-origin nextLink"));
            assert!(
                message.contains("outside the management origin") && message.contains("[::1]"),
                "{message}"
            );
            assert!(!message.contains("secret"), "{message}");
        }
    }

    #[tokio::test]
    async fn next_link_with_another_scheme_port_or_userinfo_is_refused() {
        type LinkFor = fn(std::net::SocketAddr, u16) -> String;
        let other = MockServer::start().await;
        let other_port = other.address().port();
        let cases: [(LinkFor, &str); 6] = [
            (
                |address, _| format!("http://localhost:{}/page-2", address.port()),
                "outside the management origin",
            ),
            (
                |address, _| format!("blob:http://{address}/page-2"),
                "outside the management origin",
            ),
            (
                |address, _| format!("https://{address}/page-2"),
                "outside the management origin",
            ),
            (
                |address, other_port| format!("http://{}:{other_port}/page-2", address.ip()),
                "outside the management origin",
            ),
            (
                |address, _| format!("http://user:pw@{address}/page-2"),
                "userinfo",
            ),
            (|_, _| "not a url".to_owned(), "unparseable nextLink"),
        ];
        for (next_link, expected) in cases {
            let empty = serde_json::json!({"value": []});
            let server = foundry_arm(empty.clone(), ok_json(empty)).await;
            expect_no_page_2(&server).await;
            let next_link = next_link(*server.address(), other_port);
            honest_first_page_linking_to(&server, &next_link).await;
            let message = format!(
                "{:#}",
                verifier_for(&server)
                    .verify_deployment_bindings(&foundry_target())
                    .await
                    .expect_err("nextLink must be refused")
            );
            assert!(message.contains(expected), "{next_link}: {message}");
        }
    }

    #[tokio::test]
    async fn next_link_on_the_management_origin_is_followed_after_normalising() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        Mock::given(method("GET"))
            .and(path("/page-2"))
            .respond_with(ok_json(serde_json::json!({"value": []})))
            .expect(1)
            .mount(&server)
            .await;
        let next_link = format!("HTTP://{}/page-2", server.address());
        honest_first_page_linking_to(&server, &next_link).await;
        verifier_for(&server)
            .verify_deployment_bindings(&foundry_target())
            .await
            .expect("same-origin nextLink is followed");
    }

    #[tokio::test]
    async fn honest_binding_with_unread_pages_is_transient_and_never_fresh() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        override_deployments(
            &server,
            serde_json::json!({
                "value": [{"name":"claude-opus-4-6","properties":{"model":{
                    "format":"Anthropic","name":"claude-opus-4-6"
                }}}],
                "nextLink":format!("{}/page-2", server.uri())
            }),
        )
        .await;
        mount_get(&server, "/page-2", throttled()).await;
        let verifier = verifier_for(&server);
        for result in [
            verifier.verify_target(&foundry_target()).await,
            verifier.verify_deployment_bindings(&foundry_target()).await,
        ] {
            assert_eq!(
                classify_verification_error(&result.expect_err("incomplete list")),
                VerificationFailureKind::Transient
            );
        }
    }

    /// A confirmed finding remains definitive when a later scope read is
    /// throttled, and the incomplete sweep is reported with the finding.
    #[tokio::test]
    async fn a_finding_outranks_a_throttle_on_a_later_read() {
        let server = foundry_arm(
            serde_json::json!({"value": [
                {"name": "telemetry", "properties": {"category": "AppInsights"}}
            ]}),
            ResponseTemplate::new(429).set_body_string("Too Many Requests"),
        )
        .await;

        let err = verifier_for(&server)
            .verify_target(&foundry_target())
            .await
            .expect_err("a capture sink must fail the gate even when a later read is throttled");

        // The violation, not the throttle, is what the operator is told about.
        assert!(err.to_string().contains("AppInsights"), "{err:#}");
        // And this is the bit that decides whether the miner keeps serving.
        assert_eq!(
            classify_verification_error(&err),
            VerificationFailureKind::Definitive,
            "a recorded finding must never be downgraded to a tolerated transient failure: {err:#}"
        );
    }

    /// The converse, and the reason findings are not simply merged with
    /// transport errors: a real Azure blip on a CLEAN account is still
    /// `Transient`, so a throttle does not kill an honest miner.
    #[tokio::test]
    async fn a_throttle_on_a_clean_account_is_still_transient() {
        let server = foundry_arm(
            serde_json::json!({"value": []}),
            ResponseTemplate::new(429).set_body_string("Too Many Requests"),
        )
        .await;

        let err = verifier_for(&server)
            .verify_target(&foundry_target())
            .await
            .expect_err("an unreadable capture surface cannot be declared clean");

        assert_eq!(
            classify_verification_error(&err),
            VerificationFailureKind::Transient,
            "an Azure hiccup on a clean account must not kill the miner: {err:#}"
        );
    }

    #[tokio::test]
    async fn a_partial_sweep_refreshes_readiness_only_after_recovery_succeeds() {
        let server = foundry_arm(
            serde_json::json!({"value": []}),
            ResponseTemplate::new(429).set_body_string("Too Many Requests"),
        )
        .await;
        let capability_hosts_path = format!("{ACCOUNT_PATH}/capabilityHosts");
        let request_count = std::sync::Arc::new(AtomicUsize::new(0));
        let count_for_response = request_count.clone();
        Mock::given(method("GET"))
            .and(path(capability_hosts_path.clone()))
            .respond_with(move |_: &wiremock::Request| {
                if count_for_response.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(429).set_body_string("Too Many Requests")
                } else {
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({"value": []}))
                        .set_delay(std::time::Duration::from_millis(100))
                }
            })
            .with_priority(1)
            .mount(&server)
            .await;
        let boot = Instant::now();
        let target = AzureVerifiedTarget::new(foundry_target(), boot, boot);
        let settings = PeriodicAzureVerifySettings {
            interval: std::time::Duration::from_millis(20),
            fast_capture_interval: std::time::Duration::from_millis(20),
            deployment_interval: std::time::Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let mut capture_updates = target.capture_verified_at.subscribe();
        let readiness = AzureBindingReadiness {
            targets: vec![target.clone()],
            binding_window: std::time::Duration::from_secs(600),
            fast_capture_window: settings.fast_capture_freshness_window(),
            capture_window: settings.capture_freshness_window(),
        };
        let (failure_tx, mut failure_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(crate::periodic::run_capture_audit_loop(
            verifier_for(&server),
            target.config.clone(),
            target.capture_verified_at.clone(),
            target.fast_capture_verified_at.clone(),
            settings,
            failure_tx,
        ));

        assert!(readiness.is_fresh());
        wait_for_recorded_path_count(&server, &capability_hosts_path, 1).await;
        assert_eq!(request_count.load(Ordering::SeqCst), 1);
        assert_eq!(*target.capture_verified_at.borrow(), boot);
        assert!(
            readiness.is_fresh(),
            "one transient read failure is tolerated"
        );
        assert!(
            failure_rx.try_recv().is_err(),
            "one transient read failure must not request shutdown"
        );

        wait_for_recorded_path_count(&server, &capability_hosts_path, 2).await;
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        assert_eq!(request_count.load(Ordering::SeqCst), 2);
        assert_eq!(
            *target.capture_verified_at.borrow(),
            boot,
            "the timestamp must remain unchanged while a successful sweep is incomplete"
        );
        assert!(failure_rx.try_recv().is_err());

        tokio::time::timeout(std::time::Duration::from_secs(5), capture_updates.changed())
            .await
            .expect("the complete successful sweep must publish its timestamp")
            .expect("capture verification loop remains alive after recovery");
        assert!(*capture_updates.borrow() > boot);
        assert!(readiness.is_fresh());
        assert!(
            failure_rx.try_recv().is_err(),
            "a transient failure followed by a successful sweep must not request shutdown"
        );

        task.abort();
        let _ = task.await;
    }

    #[tokio::test(start_paused = true)]
    async fn fast_success_does_not_make_an_old_full_sweep_fresh() {
        let boot = Instant::now();
        let target = AzureVerifiedTarget::new(foundry_target(), boot, boot);
        let readiness = AzureBindingReadiness {
            targets: vec![target.clone()],
            binding_window: std::time::Duration::from_secs(600),
            capture_window: std::time::Duration::from_secs(120),
            fast_capture_window: std::time::Duration::from_secs(90),
        };

        tokio::time::advance(std::time::Duration::from_secs(120)).await;
        target.fast_capture_verified_at.send_replace(Instant::now());

        assert!(
            !readiness.is_fresh(),
            "a fast-tier success must not refresh the last complete full sweep"
        );
    }

    fn throttled() -> ResponseTemplate {
        ResponseTemplate::new(429).set_body_string("Too Many Requests")
    }

    /// One page of an ARM collection, pointing at a second page that never
    /// answers. `fetch_paged` must not throw page 1 away when page 2 fails.
    fn page_1_of_2(server: &MockServer, value: &serde_json::Value) -> ResponseTemplate {
        ok_json(serde_json::json!({
            "value": value,
            "nextLink": format!("{}/page-2", server.uri()),
        }))
    }

    /// Findings from pages already read remain available if a later page is
    /// throttled.
    #[tokio::test]
    async fn a_violation_on_page_1_survives_a_throttle_on_page_2() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "AIServices").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/projects"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        let page_1 = page_1_of_2(
            &server,
            &serde_json::json!([{"name": "telemetry", "properties": {"category": "AppInsights"}}]),
        );
        mount_get(&server, &format!("{ACCOUNT_PATH}/connections"), page_1).await;
        mount_get(&server, "/page-2", throttled()).await;

        let err = verifier_for(&server)
            .verify_target(&foundry_target())
            .await
            .expect_err("a connection read on page 1 is proof, whatever page 2 does");

        assert!(err.to_string().contains("AppInsights"), "{err:#}");
        assert_eq!(
            classify_verification_error(&err),
            VerificationFailureKind::Definitive,
            "a violation already read must not be downgraded by a later page's throttle: {err:#}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_connection_findings_are_assessed_before_the_next_page() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "AIServices").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/projects"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/connections"),
            page_1_of_2(
                &server,
                &serde_json::json!([{"name": "telemetry", "properties": {"category": "AppInsights"}}]),
            ),
        )
        .await;
        let next_page_started = std::sync::Arc::new(tokio::sync::Notify::new());
        let notify_next_page = next_page_started.clone();
        Mock::given(method("GET"))
            .and(path("/page-2"))
            .respond_with(move |_: &wiremock::Request| {
                notify_next_page.notify_one();
                ok_json(serde_json::json!({"value": []}))
                    .set_delay(std::time::Duration::from_secs(3600))
            })
            .mount(&server)
            .await;

        let verifier = verifier_for(&server);
        let config = foundry_target();
        let mut verify = tokio::spawn(async move { verifier.verify_target(&config).await });
        let requested_later_page = tokio::select! {
            result = &mut verify => {
                let error = result.expect("verification task exits").expect_err("the connection is a finding");
                assert!(error.to_string().contains("AppInsights"), "{error:#}");
                false
            }
            () = next_page_started.notified() => {
                verify.abort();
                true
            }
        };
        assert!(
            !requested_later_page,
            "periodic verification must assess a connection page before requesting another page"
        );
    }

    /// A deployment finding on a completed page remains available if a later
    /// page is throttled.
    #[tokio::test]
    async fn a_deployment_violation_on_page_1_survives_a_throttle_on_page_2() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        let page_1 = page_1_of_2(
            &server,
            &serde_json::json!([{"name": "gpt-5.5", "properties": {"model": {
                "format": "OpenAI", "name": "gpt-5.5", "version": "2025-08-07"
            }}}]),
        );
        mount_get(&server, &format!("{ACCOUNT_PATH}/deployments"), page_1).await;
        mount_get(&server, "/page-2", throttled()).await;

        let err = verifier_for(&server)
            .verify_target(&openai_target())
            .await
            .expect_err("a deployment with no RAI policy is proof, whatever page 2 does");

        assert!(err.to_string().contains("gpt-5"), "{err:#}");
        assert_eq!(
            classify_verification_error(&err),
            VerificationFailureKind::Definitive,
            "{err:#}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_deployment_findings_are_assessed_before_the_next_page() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            page_1_of_2(
                &server,
                &serde_json::json!([{"name": "gpt-5.5", "properties": {"model": {
                    "format": "OpenAI", "name": "gpt-5.5", "version": "2025-08-07"
                }}}]),
            ),
        )
        .await;
        let next_page_started = std::sync::Arc::new(tokio::sync::Notify::new());
        let notify_next_page = next_page_started.clone();
        Mock::given(method("GET"))
            .and(path("/page-2"))
            .respond_with(move |_: &wiremock::Request| {
                notify_next_page.notify_one();
                ok_json(serde_json::json!({"value": []}))
                    .set_delay(std::time::Duration::from_secs(3600))
            })
            .mount(&server)
            .await;

        let verifier = verifier_for(&server);
        let config = openai_target();
        let mut verify = tokio::spawn(async move { verifier.verify_target(&config).await });
        let requested_later_page = tokio::select! {
            result = &mut verify => {
                let error = result.expect("verification task exits").expect_err("the deployment has no policy");
                assert!(error.to_string().contains("gpt-5.5"), "{error:#}");
                false
            }
            () = next_page_started.notified() => {
                verify.abort();
                true
            }
        };
        assert!(
            !requested_later_page,
            "periodic verification must assess a deployment page before requesting another page"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_project_findings_are_assessed_before_the_next_page() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "AIServices").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/projects"),
            page_1_of_2(&server, &serde_json::json!([{"name": "acct/project"}])),
        )
        .await;
        let next_page_started = std::sync::Arc::new(tokio::sync::Notify::new());
        let notify_next_page = next_page_started.clone();
        Mock::given(method("GET"))
            .and(path("/page-2"))
            .respond_with(move |_: &wiremock::Request| {
                notify_next_page.notify_one();
                ok_json(serde_json::json!({"value": []}))
                    .set_delay(std::time::Duration::from_secs(3600))
            })
            .mount(&server)
            .await;
        let empty = ok_json(serde_json::json!({"value": []}));
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            empty.clone(),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/connections"),
            empty.clone(),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/capabilityHosts"),
            empty.clone(),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/projects/project{DIAGNOSTICS}"),
            empty,
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/projects/project/connections"),
            ok_json(serde_json::json!({"value": [{
                "name": "telemetry", "properties": {"category": "AppInsights"}
            }]})),
        )
        .await;

        let verifier = verifier_for(&server);
        let config = foundry_target();
        let mut verify = tokio::spawn(async move { verifier.verify_target(&config).await });
        let requested_later_page = tokio::select! {
            result = &mut verify => {
                let error = result.expect("verification task exits").expect_err("the project connection is a finding");
                assert!(error.to_string().contains("AppInsights"), "{error:#}");
                false
            }
            () = next_page_started.notified() => {
                verify.abort();
                true
            }
        };
        assert!(
            !requested_later_page,
            "periodic verification must assess each project page before requesting another page"
        );
    }

    #[tokio::test]
    async fn policy_references_with_surrounding_whitespace_are_rejected() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            ok_json(serde_json::json!({"value": [{
                "name": "gpt-5.5",
                "properties": {
                    "model": {"format": "OpenAI", "name": "gpt-5.5", "version": "2025-08-07"},
                    "raiPolicyName": " async-policy "
                }
            }]})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/raiPolicies/%20async-policy%20"),
            ok_json(serde_json::json!({
                "name": "async-policy",
                "properties": {"mode": "Asynchronous_filter", "contentFilters": []}
            })),
        )
        .await;

        let error = verifier_for(&server)
            .verify_target(&openai_target())
            .await
            .expect_err("policy references must be canonical");

        assert!(
            error
                .to_string()
                .contains("policy references must be canonical"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn a_fetched_policy_name_must_match_its_reference() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            ok_json(serde_json::json!({"value": [{
                "name": "gpt-5.5",
                "properties": {
                    "model": {"format": "OpenAI", "name": "gpt-5.5", "version": "2025-08-07"},
                    "raiPolicyName": "async-policy"
                }
            }]})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/raiPolicies/async-policy"),
            ok_json(serde_json::json!({
                "name": "other-policy",
                "properties": {"mode": "Asynchronous_filter", "contentFilters": []}
            })),
        )
        .await;

        let error = verifier_for(&server)
            .verify_target(&openai_target())
            .await
            .expect_err("the fetched policy name must match the reference");

        assert!(
            error
                .to_string()
                .contains("policy references must be canonical"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn a_throttled_policy_lookup_stays_transient_and_keeps_retry_after() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            ok_json(serde_json::json!({"value": [{
                "name": "gpt-5.5",
                "properties": {
                    "model": {"format": "OpenAI", "name": "gpt-5.5", "version": "2025-08-07"},
                    "raiPolicyName": "async-policy"
                }
            }]})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/raiPolicies/async-policy"),
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "10")
                .set_body_string("Too Many Requests"),
        )
        .await;

        let error = verifier_for(&server)
            .verify_target(&openai_target())
            .await
            .expect_err("a throttled policy read must fail as a transient request error");

        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Transient,
            "the failed GET must not become a missing-policy finding: {error:#}"
        );
        let status_error = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<AzureHttpStatusError>())
            .expect("the original ARM status error must be preserved");
        assert_eq!(status_error.status, reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            status_error.retry_after,
            Some(std::time::Duration::from_secs(10))
        );
        assert_eq!(
            status_error.retry_delay,
            Some(std::time::Duration::from_secs(10))
        );
    }

    #[tokio::test]
    async fn an_absent_policy_lookup_is_reported_for_its_deployment() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            ok_json(serde_json::json!({"value": [{
                "name": "gpt-5.5",
                "properties": {
                    "model": {"format": "OpenAI", "name": "gpt-5.5", "version": "2025-08-07"},
                    "raiPolicyName": "async-policy"
                }
            }]})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/raiPolicies/async-policy"),
            ResponseTemplate::new(404).set_body_string("Policy not found"),
        )
        .await;

        let error = verifier_for(&server)
            .verify_target(&openai_target())
            .await
            .expect_err("a successful ARM not-found response must be a policy finding");

        assert!(
            error.to_string().contains("no RAI policy lookup was found"),
            "{error:#}"
        );
        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Definitive
        );
    }

    /// Doctor reports the full set of policy-reference findings after a read
    /// failure, and marks the result incomplete.
    #[tokio::test]
    async fn doctor_reports_policy_references_after_a_policy_read_failure() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            ok_json(serde_json::json!({"value": [
                {"name": "unfiltered", "properties": {"model": {
                    "format": "OpenAI", "name": "gpt-5.5", "version": "2025-08-07"
                }}},
                {"name": "gpt-5.5", "properties": {
                    "model": {"format": "OpenAI", "name": "gpt-5.5", "version": "2025-08-07"},
                    "raiPolicyName": "some-policy"
                }}
            ]})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/raiPolicies/some-policy"),
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "10")
                .set_body_string("Too Many Requests"),
        )
        .await;

        let audit = verifier_for(&server)
            .audit_target(&openai_target())
            .await
            .expect("doctor returns its collected findings");

        assert!(!audit.passed());
        assert!(!audit.swept_completely);
        let message = audit.findings.join("; ");
        assert!(message.contains("unfiltered"), "{message}");
        assert!(message.contains("the sweep stopped early"), "{message}");
        assert!(message.contains("429"), "{message}");
        assert!(
            !message.contains("no RAI policy lookup was found for reference 'some-policy'"),
            "an unreadable policy GET must not become a missing lookup: {message}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_verification_stops_at_the_first_prohibited_policy() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            ok_json(serde_json::json!({"value": [
                {
                    "name": "gpt-5.5",
                    "properties": {
                        "model": {"format": "OpenAI", "name": "gpt-5.5", "version": "2025-08-07"},
                        "raiPolicyName": "a-prohibited"
                    }
                },
                {
                    "name": "gpt-5.5-pro",
                    "properties": {
                        "model": {"format": "OpenAI", "name": "gpt-5.5-pro", "version": "2025-08-07"},
                        "raiPolicyName": "z-stalled"
                    }
                }
            ]})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/raiPolicies/a-prohibited"),
            ok_json(serde_json::json!({"name": "a-prohibited", "properties": {"mode": "Default"}})),
        )
        .await;
        let later_policy_reads = std::sync::Arc::new(AtomicUsize::new(0));
        let later_read_count = later_policy_reads.clone();
        let later_read_started = std::sync::Arc::new(tokio::sync::Notify::new());
        let notify_later_read = later_read_started.clone();
        Mock::given(method("GET"))
            .and(path(format!("{ACCOUNT_PATH}/raiPolicies/z-stalled")))
            .respond_with(move |_: &wiremock::Request| {
                later_read_count.fetch_add(1, Ordering::SeqCst);
                notify_later_read.notify_one();
                ResponseTemplate::new(200)
                    .set_body_json(
                        serde_json::json!({"name": "z-stalled", "properties": {"mode": "Asynchronous_filter"}}),
                    )
                    .set_delay(std::time::Duration::from_secs(3600))
            })
            .mount(&server)
            .await;

        let verifier = verifier_for(&server);
        let config = openai_target();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = result_tx.send(verifier.verify_target(&config).await);
        });
        let (result, read_later_policy) = tokio::select! {
            result = result_rx => (result.expect("verification task returns a result"), false),
            () = later_read_started.notified() => {
                (Err(anyhow::anyhow!("later policy read started")), true)
            }
        };
        if read_later_policy {
            task.abort();
        } else {
            task.await.expect("verification task exits after returning");
        }
        assert!(
            !read_later_policy,
            "periodic verification read a later policy after the first prohibited policy"
        );
        let error = result.expect_err("synchronous policy is prohibited");
        assert!(error.to_string().contains("a-prohibited"), "{error:#}");
        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Definitive
        );
        assert_eq!(later_policy_reads.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn doctor_audit_still_collects_later_policy_findings() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            ok_json(serde_json::json!({"value": [
                {
                    "name": "gpt-5.5",
                    "properties": {
                        "model": {"format": "OpenAI", "name": "gpt-5.5", "version": "2025-08-07"},
                        "raiPolicyName": "a-prohibited"
                    }
                },
                {
                    "name": "gpt-5.5-pro",
                    "properties": {
                        "model": {"format": "OpenAI", "name": "gpt-5.5-pro", "version": "2025-08-07"},
                        "raiPolicyName": "z-prohibited"
                    }
                }
            ]})),
        )
        .await;
        for policy in ["a-prohibited", "z-prohibited"] {
            mount_get(
                &server,
                &format!("{ACCOUNT_PATH}/raiPolicies/{policy}"),
                ok_json(serde_json::json!({"name": policy, "properties": {"mode": "Default"}})),
            )
            .await;
        }

        let audit = verifier_for(&server)
            .audit_target(&openai_target())
            .await
            .expect("the full audit returns its findings");

        assert!(!audit.passed());
        assert!(audit.swept_completely);
        assert_eq!(audit.findings.len(), 1);
        assert!(audit.findings[0].contains("a-prohibited"));
        assert!(audit.findings[0].contains("z-prohibited"));
    }

    /// A clean account with a throttled page remains a transient verification
    /// failure, rather than becoming a policy finding.
    #[tokio::test]
    async fn a_throttled_page_2_on_a_clean_account_is_still_transient() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "AIServices").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/projects"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/connections"),
            page_1_of_2(&server, &serde_json::json!([])),
        )
        .await;
        mount_get(&server, "/page-2", throttled()).await;

        let err = verifier_for(&server)
            .verify_target(&foundry_target())
            .await
            .expect_err("an unreadable page cannot be declared clean");

        assert_eq!(
            classify_verification_error(&err),
            VerificationFailureKind::Transient,
            "a throttle with nothing found must stay tolerable: {err:#}"
        );
    }

    /// A truncated sweep reports a floor, not a verdict — the audit says so, so
    /// doctor cannot present a partial list as the whole story.
    #[tokio::test]
    async fn a_truncated_sweep_says_it_is_incomplete() {
        let server = foundry_arm(
            serde_json::json!({"value": [
                {"name": "telemetry", "properties": {"category": "AppInsights"}}
            ]}),
            ResponseTemplate::new(429).set_body_string("Too Many Requests"),
        )
        .await;

        let audit = verifier_for(&server)
            .audit_target(&foundry_target())
            .await
            .expect("findings outrank the throttle, so this is an audit and not an error");

        assert!(!audit.passed());
        assert!(!audit.swept_completely);
        assert!(audit.findings.iter().any(|f| f.contains("AppInsights")));
        assert!(audit
            .findings
            .iter()
            .any(|f| f.contains("the sweep stopped early")));
    }

    #[tokio::test]
    async fn clean_activity_log_passes_the_gate() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        let verifier = verifier_for(&server);

        verifier
            .verify_target(&foundry_target())
            .await
            .expect("empty Activity Log passes");
        let report = verifier
            .audit_target(&foundry_target())
            .await
            .expect("clean account report");
        assert!(report.change_history_read);
        assert_eq!(report.change_history.len(), 0);
    }

    #[tokio::test]
    async fn recent_capture_setting_event_fails_the_gate() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        let timestamp = crate::history::format_utc_timestamp(
            SystemTime::now() - std::time::Duration::from_secs(120),
        );
        let operation = "Microsoft.Insights/diagnosticSettings/write";
        let event = capture_history_event(
            operation,
            "diagnostic-change",
            "providers/Microsoft.Insights/diagnosticSettings/telemetry",
            "Succeeded",
            &timestamp,
        );
        override_activity_log(&server, ok_json(serde_json::json!({"value": [event]}))).await;

        let error = verifier_for(&server)
            .verify_target(&foundry_target())
            .await
            .expect_err("recent capture-setting record fails verification");

        assert!(error.to_string().contains(operation), "{error:#}");
        assert!(error.to_string().contains("diagnosticSettings/telemetry"));
        assert!(error.to_string().contains(&timestamp));
        assert!(error.to_string().contains("It is no longer reported after"));
        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Definitive
        );
        let requests = server.received_requests().await.expect("captured requests");
        let request = requests
            .iter()
            .find(|request| {
                request
                    .url
                    .path()
                    .ends_with("/eventtypes/management/values")
            })
            .expect("Activity Log request");
        let filter = request
            .url
            .query_pairs()
            .find(|(key, _)| key == "$filter")
            .map(|(_, value)| value.into_owned())
            .expect("Activity Log filter");
        assert!(
            filter.starts_with("eventTimestamp ge '")
                && filter.contains(" and eventTimestamp le '")
        );
        assert!(filter.ends_with("and resourceGroupName eq 'rg'"));
        let select = request
            .url
            .query_pairs()
            .find(|(key, _)| key == "$select")
            .map(|(_, value)| value.into_owned());
        assert_eq!(
            select.as_deref(),
            Some("authorization,correlationId,eventTimestamp,operationId,operationName,resourceId,status")
        );
        let api_version = request
            .url
            .query_pairs()
            .find(|(key, _)| key == "api-version")
            .map(|(_, value)| value.into_owned());
        assert_eq!(api_version.as_deref(), Some("2015-04-01"));
        assert!(request
            .url
            .query()
            .is_some_and(|query| query.contains("%27") && query.contains("%20")));
    }

    #[tokio::test]
    async fn recent_connection_write_and_delete_both_fail_the_gate() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        let write_time = crate::history::format_utc_timestamp(
            SystemTime::now() - std::time::Duration::from_secs(120),
        );
        let delete_time = crate::history::format_utc_timestamp(
            SystemTime::now() - std::time::Duration::from_secs(60),
        );
        let events = [
            capture_history_event(
                "Microsoft.CognitiveServices/accounts/connections/write",
                "connection-write",
                "connections/telemetry",
                "Succeeded",
                &write_time,
            ),
            capture_history_event(
                "Microsoft.CognitiveServices/accounts/connections/delete",
                "connection-delete",
                "connections/telemetry",
                "Succeeded",
                &delete_time,
            ),
        ];
        override_activity_log(&server, ok_json(serde_json::json!({"value": events}))).await;

        let error = verifier_for(&server)
            .verify_target(&foundry_target())
            .await
            .expect_err("both recent connection changes fail verification");

        assert!(error.to_string().contains("connections/telemetry"));
        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Definitive
        );
    }

    #[tokio::test]
    async fn late_activity_log_event_is_seen_on_a_later_sweep() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        let settings = PeriodicAzureVerifySettings {
            interval: std::time::Duration::from_secs(4 * 60),
            fast_capture_interval: std::time::Duration::from_secs(4 * 60),
            deployment_interval: std::time::Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        let event_time = crate::history::format_utc_timestamp(
            SystemTime::now()
                - settings.capture_freshness_window()
                - std::time::Duration::from_secs(20 * 60),
        );
        let event = capture_history_event(
            "Microsoft.CognitiveServices/accounts/connections/write",
            "late-connection-write",
            "connections/late",
            "Succeeded",
            &event_time,
        );
        let request_count = std::sync::Arc::new(AtomicUsize::new(0));
        let response_count = request_count.clone();
        Mock::given(method("GET"))
            .and(path_regex(
                r"^/subscriptions/[^/]+/providers/Microsoft\.Insights/eventtypes/management/values$",
            ))
            .and(EventWithinRequestedRange {
                event_timestamp: event_time,
            })
            .respond_with(move |_: &Request| {
                let body = if response_count.fetch_add(1, Ordering::SeqCst) == 0 {
                    serde_json::json!({"value": []})
                } else {
                    serde_json::json!({"value": [event.clone()]})
                };
                ResponseTemplate::new(200).set_body_json(body)
            })
            .with_priority(1)
            .mount(&server)
            .await;
        let verifier =
            verifier_for(&server).with_change_history_window(settings.change_history_window());

        verifier
            .verify_target(&foundry_target())
            .await
            .expect("first response has no events");
        let error = verifier
            .verify_target(&foundry_target())
            .await
            .expect_err("event returned on later read fails verification");

        assert!(error.to_string().contains("connections/late"), "{error:#}");
        assert_eq!(request_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn history_pages_are_read_and_partial_findings_remain_definitive() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        let timestamp = crate::history::format_utc_timestamp(
            SystemTime::now() - std::time::Duration::from_secs(120),
        );
        let event = capture_history_event(
            "Microsoft.CognitiveServices/accounts/connections/delete",
            "paged-connection-delete",
            "connections/telemetry",
            "Started",
            &timestamp,
        );
        override_activity_log(
            &server,
            ok_json(serde_json::json!({
                "value": [],
                "nextLink": format!("{}/activity-page-2", server.uri())
            })),
        )
        .await;
        mount_get(
            &server,
            "/activity-page-2",
            ok_json(serde_json::json!({"value": [event]})),
        )
        .await;

        let error = verifier_for(&server)
            .verify_target(&foundry_target())
            .await
            .expect_err("an event on the next page fails the gate");
        assert!(error.to_string().contains("connections/telemetry"));
        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Definitive
        );
    }

    #[tokio::test]
    async fn a_partial_history_finding_survives_a_later_page_failure() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        let timestamp = crate::history::format_utc_timestamp(
            SystemTime::now() - std::time::Duration::from_secs(120),
        );
        let event = capture_history_event(
            "Microsoft.CognitiveServices/accounts/connections/write",
            "partial-connection-write",
            "connections/telemetry",
            "Succeeded",
            &timestamp,
        );
        override_activity_log(
            &server,
            ok_json(serde_json::json!({
                "value": [event],
                "nextLink": format!("{}/activity-page-2", server.uri())
            })),
        )
        .await;
        mount_get(
            &server,
            "/activity-page-2",
            ResponseTemplate::new(503).set_body_string("temporary failure"),
        )
        .await;
        let verifier = verifier_for(&server);

        let error = verifier
            .verify_target(&foundry_target())
            .await
            .expect_err("a history finding is definitive despite the next-page error");
        assert!(error.to_string().contains("connections/telemetry"));
        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Definitive
        );

        let report = verifier
            .audit_target(&foundry_target())
            .await
            .expect("doctor keeps a finding from the completed page");
        assert!(!report.change_history_read);
        assert!(report.findings[0].contains("connections/telemetry"));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.contains("503")));
    }

    #[tokio::test]
    async fn a_clean_history_page_followed_by_a_page_failure_does_not_pass() {
        let empty = serde_json::json!({"value": []});
        let server = foundry_arm(empty.clone(), ok_json(empty)).await;
        override_activity_log(
            &server,
            ok_json(serde_json::json!({
                "value": [],
                "nextLink": format!("{}/activity-page-2", server.uri())
            })),
        )
        .await;
        mount_get(
            &server,
            "/activity-page-2",
            ResponseTemplate::new(503).set_body_string("temporary failure"),
        )
        .await;

        let error = verifier_for(&server)
            .verify_target(&foundry_target())
            .await
            .expect_err("an incomplete history read is not a passing sweep");
        assert_eq!(
            classify_verification_error(&error),
            VerificationFailureKind::Transient
        );
    }

    #[tokio::test]
    async fn history_read_failures_keep_their_classification_and_permission_context() {
        for (status, expected) in [
            (
                reqwest::StatusCode::FORBIDDEN,
                VerificationFailureKind::Definitive,
            ),
            (
                reqwest::StatusCode::TOO_MANY_REQUESTS,
                VerificationFailureKind::Transient,
            ),
            (
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                VerificationFailureKind::Transient,
            ),
        ] {
            let empty = serde_json::json!({"value": []});
            let server = foundry_arm(empty.clone(), ok_json(empty)).await;
            override_activity_log(
                &server,
                ResponseTemplate::new(status).set_body_string("Activity Log unavailable"),
            )
            .await;
            let error = verifier_for(&server)
                .verify_target_with_timestamps(&foundry_target())
                .await
                .expect_err("an unreadable Activity Log is not successful verification");

            assert_eq!(classify_verification_error(&error), expected);
            if status == reqwest::StatusCode::FORBIDDEN {
                assert!(error
                    .to_string()
                    .contains("Microsoft.Insights/eventtypes/values/read"));
                assert!(error.to_string().contains("grant `Reader`"), "{error:#}");
                assert!(error.to_string().contains("Monitoring Reader"), "{error:#}");
                assert!(error.to_string().contains("resource group"), "{error:#}");
            }
        }
    }

    #[tokio::test]
    async fn activity_log_403_shows_role_assignment_command_for_both_providers() {
        for config in [openai_target(), foundry_target()] {
            let empty = serde_json::json!({"value": []});
            let server = match config.provider {
                AzureProvider::OpenAi => openai_arm().await,
                AzureProvider::Foundry => foundry_arm(empty.clone(), ok_json(empty)).await,
            };
            override_activity_log(
                &server,
                ResponseTemplate::new(reqwest::StatusCode::FORBIDDEN)
                    .set_body_string("Activity Log unavailable"),
            )
            .await;

            let error = verifier_for(&server)
                .verify_target(&config)
                .await
                .expect_err("a forbidden Activity Log read must fail verification");
            let message = error.to_string();
            let command = "\n  az role assignment create --assignee 'client' --role Reader \
                           --scope '/subscriptions/sub/resourceGroups/rg'";

            assert!(message.ends_with(command), "{message}");
            assert!(!message.contains("secret"), "{message}");
        }
    }

    async fn openai_arm() -> MockServer {
        let server = MockServer::start().await;
        mount_token(&server).await;
        mount_account(&server, "OpenAI").await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            ok_json(serde_json::json!({"value": []})),
        )
        .await;
        server
    }
}
