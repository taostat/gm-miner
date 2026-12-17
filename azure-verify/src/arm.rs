//! The ARM/Entra read surface the verification needs: a token, an account, its
//! diagnostic settings, its child collections, its deployments, its RAI policies.
//!
//! Every request is a read. Nothing in this crate mutates an operator's Azure
//! estate — the fixes are printed as `az` commands for the operator to run.

use std::collections::HashMap;
use std::fmt;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use reqwest::{Client, StatusCode, Url};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use tokio::sync::Mutex;
#[cfg(test)]
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::config::AzureVerifyConfig;
use crate::endpoint::AzureEndpoint;
use crate::error::{classify_verification_error, status_is_transient, VerificationFailureKind};

const MANAGEMENT_SCOPE: &str = "https://management.azure.com/.default";
/// Account, deployment, and project calls use this stable version. The project
/// collection requires at least `2025-06-01`.
pub(crate) const ARM_API_VERSION: &str = "2026-05-01";
/// Latest stable API version for RAI policy reads, kept separate from the
/// account, deployment, and project request version.
pub(crate) const RAI_POLICY_API_VERSION: &str = "2026-11-01";
/// `Microsoft.Insights/diagnosticSettings` has only ever shipped as this
/// preview version; there is no stable one.
const DIAGNOSTIC_SETTINGS_API_VERSION: &str = "2021-05-01-preview";

/// The public ARM control plane. The verifier points here unless a test
/// substitutes a stub.
pub const MANAGEMENT_BASE_URL: &str = "https://management.azure.com";
/// The public Entra token endpoint host.
pub const LOGIN_BASE_URL: &str = "https://login.microsoftonline.com";

#[derive(Debug, Deserialize)]
pub(crate) struct TokenResponse {
    pub(crate) access_token: String,
    #[serde(default)]
    pub(crate) expires_in: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ArmAccount {
    pub(crate) id: String,
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) properties: ArmAccountProperties,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ArmAccountProperties {
    pub(crate) custom_sub_domain_name: Option<String>,
    pub(crate) endpoint: Option<String>,
    pub(crate) rai_monitor_config: Option<Value>,
    pub(crate) user_owned_storage: Option<Value>,
}

/// `value` is deliberately NOT `#[serde(default)]`: an ARM list response whose
/// `value` key is missing or renamed must be a hard parse failure, not an empty
/// list that silently passes every capture check. Azure returns `{"value": []}`
/// for an empty collection, so this only fires on a shape we do not model.
#[derive(Debug, Deserialize)]
pub(crate) struct DiagnosticSettingsList {
    pub(crate) value: Vec<DiagnosticSetting>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DiagnosticSetting {
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) properties: DiagnosticProperties,
}

/// Only `logs` is modelled: the check is that the settings list is EMPTY, so
/// the destination fields never need reading — which also means a destination
/// field Azure adds later cannot quietly widen what passes.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DiagnosticProperties {
    #[serde(default)]
    pub(crate) logs: Vec<DiagnosticLog>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DiagnosticLog {
    pub(crate) category: Option<String>,
    pub(crate) category_group: Option<String>,
    #[serde(default)]
    pub(crate) enabled: bool,
}

/// A `Microsoft.CognitiveServices` child resource the Foundry sweep only needs
/// to *count* and name: projects, connections, capability hosts. Any of them
/// existing on an inference-only account is a capture surface we reject, so the
/// verifier never needs to interpret their bodies.
#[derive(Debug, Deserialize)]
pub(crate) struct ArmChildResource {
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) properties: ArmChildProperties,
}

impl ArmChildResource {
    /// The child's own name, without the parent qualifier ARM prefixes it with.
    ///
    /// ARM returns a nested child's `name` qualified by its parent — a project
    /// of account `acct` comes back as `acct/proj`, not `proj`. Interpolating
    /// that straight into a URL builds `/accounts/acct/projects/acct/proj`,
    /// which addresses nothing; percent-encoding it builds `acct%2Fproj`, which
    /// addresses nothing either. The path segment is the last component.
    pub(crate) fn leaf_name(&self) -> &str {
        self.name.rsplit('/').next().unwrap_or(&self.name)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ArmChildProperties {
    /// Present on connections (`AppInsights`, `AzureBlob`, …).
    pub(crate) category: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ArmChildList {
    pub(crate) value: Vec<ArmChildResource>,
    #[serde(rename = "nextLink")]
    pub(crate) next_link: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ArmDeploymentList {
    pub(crate) value: Vec<ArmDeployment>,
    #[serde(rename = "nextLink")]
    pub(crate) next_link: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ArmDeployment {
    pub(crate) name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) properties: ArmDeploymentProperties,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ArmDeploymentProperties {
    pub(crate) rai_policy_name: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) model: ArmDeploymentModel,
}

// ARM can represent absent deployment metadata by omitting the object or by
// returning null. Both belong in the binding check for this deployment.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// `format` is the publisher of the deployed model — `OpenAI`, `Anthropic`, …
/// (`Azure-Samples/claude` deploys Claude with `format: 'Anthropic'`). It is a
/// free-form string in the ARM schema, not an enum, so unknown values must be
/// treated as "might be governed by Azure's RAI filter" and checked.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ArmDeploymentModel {
    pub(crate) format: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) version: Option<String>,
}

/// Deployments with this model format are served by Anthropic, not by Azure's
/// own inference stack, so Azure's RAI content filter is not in their request
/// path and its mode says nothing about whether they stream.
pub(crate) const ANTHROPIC_MODEL_FORMAT: &str = "Anthropic";

#[derive(Debug, Error)]
#[error("{label} request failed ({status}): {body}")]
pub(crate) struct AzureHttpStatusError {
    pub(crate) label: &'static str,
    pub(crate) status: StatusCode,
    pub(crate) body: String,
    pub(crate) retry_after: Option<Duration>,
    pub(crate) retry_delay: Option<Duration>,
}

impl AzureHttpStatusError {
    pub(crate) fn retry_delay(&self) -> Option<Duration> {
        self.retry_delay.or(self.retry_after)
    }
}

/// Which `Microsoft.CognitiveServices` scope a child collection hangs off:
/// the account itself, or one of its Foundry projects.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ArmScope<'a> {
    Account,
    Project(&'a str),
}

impl ArmScope<'_> {
    /// How the scope is named in a verification failure the operator reads.
    pub(crate) fn label(self) -> String {
        match self {
            Self::Account => "account".to_owned(),
            Self::Project(project) => format!("project '{project}'"),
        }
    }
}

/// The ARM reader: one pooled HTTP client plus the control-plane hosts it talks
/// to. Production points at Azure; tests point at a stub (`with_endpoints`).
#[derive(Debug, Clone)]
pub struct AzureVerifier {
    pub(crate) client: Client,
    pub(crate) management_base: String,
    pub(crate) login_base: String,
    token_cache: Arc<Mutex<HashMap<String, CachedEntraToken>>>,
    arm_retry: Arc<ArmRetryCoordinator>,
    pub(crate) change_history_window: Duration,
}

#[derive(Clone)]
struct CachedEntraToken {
    access_token: String,
    expires_at: Instant,
}

impl fmt::Debug for CachedEntraToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CachedEntraToken")
            .field("access_token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub(crate) enum ArmRequestClass {
    Binding,
    Capture,
    CaptureSettings,
    CaptureDeployment,
    ChangeHistory,
    StreamingPolicy,
}

/// Azure documents subscription/service-principal/operation limits and
/// additional resource-provider limits. This local cooldown is narrower:
/// account plus request class, so one target's response cannot consume another
/// target's binding window. ARM can still enforce the broader documented
/// limits: <https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/request-limits-and-throttling>
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
enum RetryKey {
    Entra {
        tenant_id: String,
        client_id: String,
    },
    Arm {
        subscription_id: String,
        resource_group: String,
        account_name: String,
        request_class: ArmRequestClass,
    },
}

impl RetryKey {
    fn entra(config: &AzureVerifyConfig) -> Self {
        Self::Entra {
            tenant_id: config.tenant_id.to_ascii_lowercase(),
            client_id: config.client_id.to_ascii_lowercase(),
        }
    }

    fn arm(
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        request_class: ArmRequestClass,
    ) -> Self {
        Self::Arm {
            subscription_id: config.subscription_id.to_ascii_lowercase(),
            resource_group: config.resource_group.to_ascii_lowercase(),
            account_name: endpoint.account_name.to_ascii_lowercase(),
            request_class,
        }
    }
}

#[derive(Debug, Default)]
struct ArmRetryState {
    consecutive_failures: u32,
    retry_until: Option<Instant>,
}

#[derive(Debug, Default)]
struct ArmRetryCoordinator {
    states: Mutex<HashMap<RetryKey, ArmRetryState>>,
    #[cfg(test)]
    changed: Notify,
}

impl ArmRetryCoordinator {
    async fn wait_until_ready(&self, key: &RetryKey) {
        loop {
            let retry_until = {
                let mut states = self.states.lock().await;
                let Some(state) = states.get_mut(key) else {
                    return;
                };
                match state.retry_until {
                    Some(retry_until) if retry_until > Instant::now() => Some(retry_until),
                    _ => {
                        state.retry_until = None;
                        None
                    }
                }
            };
            let Some(retry_until) = retry_until else {
                return;
            };
            tokio::time::sleep_until(retry_until).await;
        }
    }

    async fn note_transient_failure(
        &self,
        key: &RetryKey,
        retry_after: Option<Duration>,
    ) -> Duration {
        let now = Instant::now();
        let mut states = self.states.lock().await;
        let state = states.entry(key.clone()).or_default();
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        let delay = retry_after
            .filter(|delay| !delay.is_zero())
            .unwrap_or_else(|| bounded_retry_backoff(state.consecutive_failures));
        let requested_until = now + delay.min(MAX_RETRY_AFTER_DELAY);
        let retry_until = state
            .retry_until
            .map_or(requested_until, |current| current.max(requested_until));
        state.retry_until = Some(retry_until);
        #[cfg(test)]
        self.changed.notify_one();
        retry_until.saturating_duration_since(now)
    }

    async fn note_success(&self, key: &RetryKey) {
        if let Some(state) = self.states.lock().await.get_mut(key) {
            state.consecutive_failures = 0;
            state.retry_until = None;
        }
    }

    #[cfg(test)]
    async fn wait_for_retry_deadline(&self, key: &RetryKey) -> Instant {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            if let Some(retry_until) = self
                .states
                .lock()
                .await
                .get(key)
                .and_then(|state| state.retry_until)
            {
                return retry_until;
            }
            changed.await;
        }
    }
}

const MAX_RETRY_AFTER_DELAY: Duration = Duration::from_secs(60);
const MAX_EXPONENTIAL_BACKOFF_MILLIS: u64 = 30_000;
const TOKEN_CACHE_DEFAULT_TTL: Duration = Duration::from_secs(300);
const TOKEN_EXPIRY_SKEW_SECS: u64 = 60;
static RETRY_JITTER_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub(crate) fn bounded_retry_backoff(consecutive_failures: u32) -> Duration {
    let exponent = consecutive_failures.saturating_sub(1).min(5);
    let base_millis = (1_u64 << exponent)
        .saturating_mul(1_000)
        .min(MAX_EXPONENTIAL_BACKOFF_MILLIS);
    let minimum_millis = base_millis / 2;
    let maximum_millis = (base_millis + base_millis / 2).min(MAX_EXPONENTIAL_BACKOFF_MILLIS);
    let jitter_span = maximum_millis - minimum_millis + 1;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seed = now.as_secs()
        ^ u64::from(now.subsec_nanos())
        ^ RETRY_JITTER_SEQUENCE
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let jitter = splitmix64(seed) % jitter_span;
    Duration::from_millis(minimum_millis + jitter)
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn parse_retry_after(value: &str) -> Option<Duration> {
    parse_retry_after_at(value, SystemTime::now())
}

fn parse_retry_after_at(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds).min(MAX_RETRY_AFTER_DELAY));
    }

    let retry_at = parse_imf_fixdate(value)?;
    Some(
        retry_at
            .duration_since(now)
            .unwrap_or_default()
            .min(MAX_RETRY_AFTER_DELAY),
    )
}

fn parse_imf_fixdate(value: &str) -> Option<SystemTime> {
    let (weekday, date) = value.split_once(", ")?;
    if !matches!(
        weekday,
        "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun"
    ) {
        return None;
    }
    let mut parts = date.split_ascii_whitespace();
    let day = parts.next()?.parse::<u32>().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year = parts.next()?.parse::<i64>().ok()?;
    let time = parts.next()?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    let mut time_parts = time.split(':');
    let hour = time_parts.next()?.parse::<u32>().ok()?;
    let minute = time_parts.next()?.parse::<u32>().ok()?;
    let second = time_parts.next()?.parse::<u32>().ok()?;
    if time_parts.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    if day == 0 || day > days_in_month(year, month)? {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    let timestamp = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second))?;
    let timestamp = u64::try_from(timestamp).ok()?;
    UNIX_EPOCH.checked_add(Duration::from_secs(timestamp))
}

pub(crate) fn days_in_month(year: i64, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if year.rem_euclid(400) == 0
            || (year.rem_euclid(4) == 0 && year.rem_euclid(100) != 0) =>
        {
            Some(29)
        }
        2 => Some(28),
        _ => None,
    }
}

/// Convert a Gregorian calendar date to the number of days since 1970-01-01.
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1601..=9999).contains(&year) {
        return None;
    }
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = i64::from(month) + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    Some(era * 146_097 + day_of_era - 719_468)
}

/// Convert days since 1970-01-01 to a Gregorian calendar date.
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    (
        year,
        u32::try_from(month).unwrap_or_default(),
        u32::try_from(day).unwrap_or_default(),
    )
}

impl AzureVerifier {
    /// A verifier against the real Azure control plane.
    ///
    /// One HTTP client, reused across targets and across every periodic cycle:
    /// rebuilding it per call would throw away the connection pool and re-read
    /// the system trust store on each verification.
    ///
    /// # Errors
    /// Returns an error if the HTTP client cannot be built.
    pub fn new() -> Result<Self> {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .context("build Azure verification HTTP client")?;
        Ok(Self::with_endpoints(
            client,
            MANAGEMENT_BASE_URL,
            LOGIN_BASE_URL,
        ))
    }

    /// The test seam: the same verification, against a stubbed ARM/Entra pair.
    /// Nothing but tests should pass anything other than the real Azure hosts.
    #[must_use]
    pub fn with_endpoints(
        client: Client,
        management_base: impl Into<String>,
        login_base: impl Into<String>,
    ) -> Self {
        Self {
            client,
            management_base: management_base.into(),
            login_base: login_base.into(),
            token_cache: Arc::default(),
            arm_retry: Arc::default(),
            change_history_window: Duration::from_secs(60 * 60),
        }
    }

    /// Set the lookback used by boot and periodic account change-history checks.
    #[must_use]
    pub fn with_change_history_window(mut self, window: Duration) -> Self {
        self.change_history_window = window;
        self
    }

    /// The `/subscriptions/…/accounts/<name>` prefix every account-scoped read
    /// hangs off.
    fn account_url(&self, config: &AzureVerifyConfig, endpoint: &AzureEndpoint) -> String {
        format!(
            "{}/subscriptions/{}/resourceGroups/{}/providers/Microsoft.CognitiveServices/accounts/{}",
            self.management_base,
            encode_path_segment(&config.subscription_id),
            encode_path_segment(&config.resource_group),
            encode_path_segment(&endpoint.account_name),
        )
    }

    #[cfg(test)]
    pub(crate) async fn fetch_entra_token(&self, config: &AzureVerifyConfig) -> Result<String> {
        self.entra_token(config, false)
            .await
            .map(|(token, _)| token)
    }

    /// Return a token that is valid at the point the caller is about to send a
    /// request. ARM reads call this separately for every request, after any
    /// cooldown wait, instead of retaining one token for an entire sweep.
    async fn entra_token(
        &self,
        config: &AzureVerifyConfig,
        force_refresh: bool,
    ) -> Result<(String, bool)> {
        let cache_key = format!("{}:{}", config.tenant_id, config.client_id);
        if !force_refresh {
            if let Some(cached) = self.token_cache.lock().await.get(&cache_key) {
                if cached.expires_at > Instant::now() {
                    return Ok((cached.access_token.clone(), true));
                }
            }
        }

        let retry_key = RetryKey::entra(config);
        let url = format!(
            "{}/{}/oauth2/v2.0/token",
            self.login_base,
            encode_path_segment(&config.tenant_id)
        );
        self.arm_retry.wait_until_ready(&retry_key).await;
        let response = match self
            .client
            .post(&url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", config.client_id.as_str()),
                ("client_secret", config.client_secret.as_str()),
                ("scope", MANAGEMENT_SCOPE),
            ])
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => {
                let error = anyhow::Error::new(error).context(format!("POST {url}"));
                if classify_verification_error(&error) == VerificationFailureKind::Transient {
                    self.arm_retry
                        .note_transient_failure(&retry_key, None)
                        .await;
                }
                return Err(error);
            }
        };
        let status = response.status();
        if !status.is_success() {
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(parse_retry_after);
            let retry_delay = if status_is_transient(status) {
                Some(
                    self.arm_retry
                        .note_transient_failure(&retry_key, retry_after)
                        .await,
                )
            } else {
                None
            };
            let body = response.text().await.unwrap_or_default();
            return Err(AzureHttpStatusError {
                label: "Entra token",
                status,
                body,
                retry_after,
                retry_delay,
            }
            .into());
        }
        let token: TokenResponse = response
            .json()
            .await
            .context("parse Entra token response")?;
        if token.access_token.trim().is_empty() {
            bail!("Entra token response had an empty access_token");
        }
        let cache_ttl = token
            .expires_in
            .map_or(TOKEN_CACHE_DEFAULT_TTL, |expires_in| {
                Duration::from_secs(expires_in.saturating_sub(TOKEN_EXPIRY_SKEW_SECS))
            });
        if !cache_ttl.is_zero() {
            self.token_cache.lock().await.insert(
                cache_key,
                CachedEntraToken {
                    access_token: token.access_token.clone(),
                    expires_at: Instant::now() + cache_ttl,
                },
            );
        }
        self.arm_retry.note_success(&retry_key).await;
        Ok((token.access_token, false))
    }

    async fn invalidate_cached_token(&self, config: &AzureVerifyConfig, rejected: &str) {
        let cache_key = format!("{}:{}", config.tenant_id, config.client_id);
        let mut token_cache = self.token_cache.lock().await;
        if token_cache
            .get(&cache_key)
            .is_some_and(|cached| cached.access_token == rejected)
        {
            token_cache.remove(&cache_key);
        }
    }

    #[cfg(test)]
    pub(crate) async fn wait_for_arm_retry_deadline(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        request_class: ArmRequestClass,
    ) -> Instant {
        self.arm_retry
            .wait_for_retry_deadline(&RetryKey::arm(config, endpoint, request_class))
            .await
    }

    #[cfg(test)]
    pub(crate) async fn arm_retry_deadline(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        request_class: ArmRequestClass,
    ) -> Option<Instant> {
        self.arm_retry
            .states
            .lock()
            .await
            .get(&RetryKey::arm(config, endpoint, request_class))
            .and_then(|state| state.retry_until)
    }

    pub(crate) async fn fetch_arm_account(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        request_class: ArmRequestClass,
    ) -> Result<ArmAccount> {
        let url = format!(
            "{}?api-version={ARM_API_VERSION}",
            self.account_url(config, endpoint)
        );
        self.get_json(
            config,
            endpoint,
            &url,
            "Azure Cognitive Services account",
            request_class,
        )
        .await
    }

    pub(crate) async fn fetch_diagnostic_settings(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        resource_id: &str,
        request_class: ArmRequestClass,
    ) -> Result<DiagnosticSettingsList> {
        let resource_path = resource_id
            .strip_prefix('/')
            .with_context(|| format!("ARM resource id must start with '/': {resource_id}"))?;
        let url = format!(
            "{}/{resource_path}/providers/Microsoft.Insights/diagnosticSettings?api-version={DIAGNOSTIC_SETTINGS_API_VERSION}",
            self.management_base,
        );
        self.get_json(
            config,
            endpoint,
            &url,
            "Azure diagnostic settings",
            request_class,
        )
        .await
    }

    pub(crate) async fn fetch_arm_deployments(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
    ) -> PagedRead<ArmDeployment> {
        let url = format!(
            "{}/deployments?api-version={ARM_API_VERSION}",
            self.account_url(config, endpoint)
        );
        self.fetch_paged::<ArmDeploymentList>(
            config,
            endpoint,
            url,
            "Azure OpenAI deployments",
            ArmRequestClass::CaptureDeployment,
        )
        .await
    }

    pub(crate) fn arm_deployment_page_cursor<'a>(
        &'a self,
        config: &'a AzureVerifyConfig,
        endpoint: &'a AzureEndpoint,
        request_class: ArmRequestClass,
    ) -> ArmPageCursor<'a, ArmDeploymentList> {
        let url = format!(
            "{}/deployments?api-version={ARM_API_VERSION}",
            self.account_url(config, endpoint)
        );
        ArmPageCursor::new(
            self,
            config,
            endpoint,
            url,
            "Azure OpenAI deployments",
            request_class,
        )
    }

    /// Enumerate a `Microsoft.CognitiveServices` child collection (`projects`,
    /// `connections`, `capabilityHosts`) under the account or one of its
    /// projects, following `nextLink` to the end.
    pub(crate) async fn fetch_children(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        scope: ArmScope<'_>,
        collection: &str,
    ) -> PagedRead<ArmChildResource> {
        let project_segment = match scope {
            ArmScope::Account => String::new(),
            ArmScope::Project(project) => format!("/projects/{}", encode_path_segment(project)),
        };
        let url = format!(
            "{}{project_segment}/{collection}?api-version={ARM_API_VERSION}",
            self.account_url(config, endpoint)
        );
        self.fetch_paged::<ArmChildList>(
            config,
            endpoint,
            url,
            "Azure Foundry child resources",
            ArmRequestClass::Capture,
        )
        .await
    }

    pub(crate) fn child_page_cursor<'a>(
        &'a self,
        config: &'a AzureVerifyConfig,
        endpoint: &'a AzureEndpoint,
        scope: ArmScope<'_>,
        collection: &str,
        request_class: ArmRequestClass,
    ) -> ArmPageCursor<'a, ArmChildList> {
        let project_segment = match scope {
            ArmScope::Account => String::new(),
            ArmScope::Project(project) => format!("/projects/{}", encode_path_segment(project)),
        };
        let url = format!(
            "{}{project_segment}/{collection}?api-version={ARM_API_VERSION}",
            self.account_url(config, endpoint)
        );
        ArmPageCursor::new(
            self,
            config,
            endpoint,
            url,
            "Azure Foundry child resources",
            request_class,
        )
    }

    pub(crate) async fn verify_arm_deployment_pages(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
    ) -> Result<()> {
        let url = format!(
            "{}/deployments?api-version={ARM_API_VERSION}",
            self.account_url(config, endpoint)
        );
        let read = self
            .fetch_paged_checked::<ArmDeploymentList>(
                config,
                endpoint,
                url,
                "Azure deployment bindings",
                ArmRequestClass::Binding,
                |items| crate::binding::assert_deployment_bindings(config.provider, items),
            )
            .await;
        match read.failure {
            Some(failure) => Err(failure),
            None => Ok(()),
        }
    }

    pub(crate) async fn fetch_arm_rai_policy(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        policy_name: &str,
    ) -> Result<Value> {
        let url = format!(
            "{}/raiPolicies/{}?api-version={RAI_POLICY_API_VERSION}",
            self.account_url(config, endpoint),
            encode_path_segment(policy_name),
        );
        self.get_json(
            config,
            endpoint,
            &url,
            "Azure OpenAI RAI policy",
            ArmRequestClass::StreamingPolicy,
        )
        .await
    }

    /// Drain every page, and NEVER throw away what was already read.
    ///
    /// Return pages already read alongside any later paging failure. Callers
    /// assess those pages before handling the incomplete-read result, and the
    /// audit records that the sweep did not finish.
    pub(crate) async fn fetch_paged<P: ArmPage>(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        url: String,
        label: &'static str,
        request_class: ArmRequestClass,
    ) -> PagedRead<P::Item> {
        self.fetch_paged_checked::<P>(config, endpoint, url, label, request_class, |_| Ok(()))
            .await
    }

    async fn fetch_paged_checked<P: ArmPage>(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        url: String,
        label: &'static str,
        request_class: ArmRequestClass,
        check: impl Fn(&[P::Item]) -> Result<()>,
    ) -> PagedRead<P::Item> {
        let mut items = Vec::new();
        let mut cursor = ArmPageCursor::<P>::new(self, config, endpoint, url, label, request_class);
        loop {
            let value = match cursor.next_page().await {
                Ok(Some(value)) => value,
                Ok(None) => return PagedRead::complete(items),
                Err(err) => return PagedRead::truncated(items, err),
            };
            // A binding violation must stop serving before a later page can stall.
            // Audits use an unchecked reader so doctor can still enumerate findings.
            let outcome = check(&value);
            items.extend(value);
            if let Err(error) = outcome {
                return PagedRead::truncated(items, error);
            }
        }
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        config: &AzureVerifyConfig,
        endpoint: &AzureEndpoint,
        url: &str,
        label: &'static str,
        request_class: ArmRequestClass,
    ) -> Result<T> {
        let retry_key = RetryKey::arm(config, endpoint, request_class);
        let mut force_refresh = false;
        let mut retried_cached_token = false;
        let response = loop {
            self.arm_retry.wait_until_ready(&retry_key).await;
            let (token, was_cached) = self.entra_token(config, force_refresh).await?;
            let response = match self.client.get(url).bearer_auth(&token).send().await {
                Ok(response) => response,
                Err(error) => {
                    let error = anyhow::Error::new(error).context(format!("GET {url}"));
                    if classify_verification_error(&error) == VerificationFailureKind::Transient {
                        self.arm_retry
                            .note_transient_failure(&retry_key, None)
                            .await;
                    }
                    return Err(error);
                }
            };
            if response.status() == StatusCode::UNAUTHORIZED && was_cached && !retried_cached_token
            {
                self.invalidate_cached_token(config, &token).await;
                force_refresh = true;
                retried_cached_token = true;
                continue;
            }
            break response;
        };
        let status = response.status();
        if !status.is_success() {
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(parse_retry_after);
            let retry_delay = if status_is_transient(status) {
                Some(
                    self.arm_retry
                        .note_transient_failure(&retry_key, retry_after)
                        .await,
                )
            } else {
                None
            };
            let body = response.text().await.unwrap_or_default();
            return Err(AzureHttpStatusError {
                label,
                status,
                body,
                retry_after,
                retry_delay,
            }
            .into());
        }
        let parsed = response
            .json()
            .await
            .with_context(|| format!("parse {label} response"));
        match parsed {
            Ok(value) => {
                self.arm_retry.note_success(&retry_key).await;
                Ok(value)
            }
            Err(error) => {
                if classify_verification_error(&error) == VerificationFailureKind::Transient {
                    self.arm_retry
                        .note_transient_failure(&retry_key, None)
                        .await;
                    Err(error)
                } else {
                    Err(error)
                }
            }
        }
    }
}

/// What a paginated ARM read actually observed, plus the failure that stopped it
/// (if one did). Both, never one or the other: see `fetch_paged`.
pub(crate) struct PagedRead<T> {
    /// Every item read before the failure — a floor on the collection, and
    /// enough to prove a violation that appears in it.
    pub(crate) items: Vec<T>,
    /// The transport (or protocol) failure that cut the read short.
    pub(crate) failure: Option<anyhow::Error>,
}

impl<T> PagedRead<T> {
    /// A collection that was never read because it cannot exist on this account
    /// kind — not a truncation, and not a failure.
    pub(crate) fn none() -> Self {
        Self::complete(Vec::new())
    }

    fn complete(items: Vec<T>) -> Self {
        Self {
            items,
            failure: None,
        }
    }

    fn truncated(items: Vec<T>, failure: anyhow::Error) -> Self {
        Self {
            items,
            failure: Some(failure),
        }
    }
}

/// An ARM list response: a page of items plus an optional `nextLink`.
pub(crate) trait ArmPage: for<'de> Deserialize<'de> {
    type Item;

    fn into_parts(self) -> (Vec<Self::Item>, Option<String>);
}

impl ArmPage for ArmDeploymentList {
    type Item = ArmDeployment;

    fn into_parts(self) -> (Vec<Self::Item>, Option<String>) {
        (self.value, self.next_link)
    }
}

impl ArmPage for ArmChildList {
    type Item = ArmChildResource;

    fn into_parts(self) -> (Vec<Self::Item>, Option<String>) {
        (self.value, self.next_link)
    }
}

pub(crate) struct ArmPageCursor<'a, P: ArmPage> {
    verifier: &'a AzureVerifier,
    config: &'a AzureVerifyConfig,
    endpoint: &'a AzureEndpoint,
    next_url: Option<String>,
    pending_failure: Option<anyhow::Error>,
    label: &'static str,
    request_class: ArmRequestClass,
    pages_read: usize,
    _page: PhantomData<P>,
}

impl<'a, P: ArmPage> ArmPageCursor<'a, P> {
    fn new(
        verifier: &'a AzureVerifier,
        config: &'a AzureVerifyConfig,
        endpoint: &'a AzureEndpoint,
        url: String,
        label: &'static str,
        request_class: ArmRequestClass,
    ) -> Self {
        Self {
            verifier,
            config,
            endpoint,
            next_url: Some(url),
            pending_failure: None,
            label,
            request_class,
            pages_read: 0,
            _page: PhantomData,
        }
    }

    pub(crate) async fn next_page(&mut self) -> Result<Option<Vec<P::Item>>> {
        if let Some(failure) = self.pending_failure.take() {
            return Err(failure);
        }
        let Some(url) = self.next_url.take() else {
            return Ok(None);
        };
        if self.pages_read >= MAX_ARM_PAGES {
            return Err(anyhow!(
                "{} paginated past {MAX_ARM_PAGES} pages; refusing to follow further",
                self.label
            ));
        }

        let page: P = self
            .verifier
            .get_json(
                self.config,
                self.endpoint,
                &url,
                self.label,
                self.request_class,
            )
            .await?;
        self.pages_read += 1;
        let (items, next_link) = page.into_parts();
        if let Some(next_link) = next_link {
            match self.checked_next_link(&next_link) {
                Ok(()) => self.next_url = Some(next_link),
                Err(failure) => self.pending_failure = Some(failure),
            }
        }
        Ok(Some(items))
    }

    /// Accepts a `nextLink` only when it stays on the management origin the
    /// verifier was configured with: same scheme, host and port, no userinfo.
    fn checked_next_link(&self, next_link: &str) -> Result<()> {
        if next_link.trim().is_empty() {
            bail!("{} response had an empty nextLink", self.label);
        }
        let label = self.label;
        let next = Url::parse(next_link)
            .map_err(|error| anyhow!("{label} response had an unparseable nextLink: {error}"))?;
        let base = Url::parse(&self.verifier.management_base)
            .with_context(|| format!("parse management base URL for {label}"))?;
        if !next.username().is_empty() || next.password().is_some() {
            bail!("{label} response had a nextLink with userinfo; refusing to follow it");
        }
        let same_origin = next.scheme() == base.scheme()
            && next.host_str() == base.host_str()
            && next.port_or_known_default() == base.port_or_known_default();
        if !same_origin {
            bail!(
                "{label} response had a nextLink on {}://{}:{}, outside the management \
                 origin; refusing to follow it",
                next.scheme(),
                next.host_str().unwrap_or_default(),
                next.port_or_known_default().unwrap_or_default(),
            );
        }
        Ok(())
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.next_url.is_none() && self.pending_failure.is_none()
    }
}

/// Upper bound on `nextLink` following. A server that keeps handing back a link
/// would otherwise wedge the verifier: at boot it never returns, and in the
/// periodic loop it would stall every later target while envoy keeps serving.
/// Far above any real ARM collection on one account.
const MAX_ARM_PAGES: usize = 100;

pub(crate) fn encode_path_segment(input: &str) -> String {
    let mut encoded = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                encoded.push('%');
                encoded.push(char::from(HEX[usize::from(byte >> 4)]));
                encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
            }
        }
    }
    encoded
}
#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests intentionally fail hard on malformed fixtures"
)]
mod tests {
    use super::*;

    #[test]
    fn a_project_name_drops_the_account_arm_qualifies_it_with() {
        // Verbatim from a live account: ARM returns a project's `name` as
        // `<account>/<project>`. Interpolated whole, this addresses nothing.
        let project: ArmChildResource =
            serde_json::from_str(r#"{"name": "hello-0323-resource/hello-0323", "properties": {}}"#)
                .expect("ARM project row must parse");

        assert_eq!(project.leaf_name(), "hello-0323");
    }

    #[test]
    fn an_unqualified_name_is_left_alone() {
        let child: ArmChildResource =
            serde_json::from_str(r#"{"name": "store", "properties": {}}"#)
                .expect("ARM child row must parse");

        assert_eq!(child.leaf_name(), "store");
    }

    #[test]
    fn deployment_model_preserves_arm_name_and_version() {
        let openai: ArmDeployment = serde_json::from_str(
            r#"{"name":"gpt-5","properties":{"model":{
                "format":"OpenAI","name":"gpt-5","version":"2025-08-07"
            }}}"#,
        )
        .expect("Azure OpenAI deployment must parse");
        assert_eq!(openai.properties.model.format.as_deref(), Some("OpenAI"));
        assert_eq!(openai.properties.model.name.as_deref(), Some("gpt-5"));
        assert_eq!(
            openai.properties.model.version.as_deref(),
            Some("2025-08-07")
        );

        let foundry: ArmDeployment = serde_json::from_str(
            r#"{"name":"claude-opus-4-6","properties":{"model":{
                "format":"Anthropic","name":"claude-opus-4-6","version":"1"
            }}}"#,
        )
        .expect("Foundry deployment must parse");
        assert_eq!(
            foundry.properties.model.name.as_deref(),
            Some("claude-opus-4-6")
        );
        assert_eq!(foundry.properties.model.version.as_deref(), Some("1"));
    }

    #[test]
    fn retry_after_accepts_seconds_http_dates_and_caps_long_delays() {
        assert_eq!(
            parse_retry_after_at("10", UNIX_EPOCH),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            parse_retry_after_at(
                "Wed, 21 Oct 2015 07:28:00 GMT",
                UNIX_EPOCH + Duration::from_secs(1_445_412_435),
            ),
            Some(Duration::from_secs(45))
        );
        assert_eq!(
            parse_retry_after_at("600", UNIX_EPOCH),
            Some(MAX_RETRY_AFTER_DELAY)
        );
        assert_eq!(parse_retry_after_at("not a date", UNIX_EPOCH), None);
    }

    #[test]
    fn fallback_retry_backoff_is_exponential_jittered_and_bounded() {
        for failures in 1..=8 {
            let delay = bounded_retry_backoff(failures);
            let base =
                Duration::from_secs(1_u64 << (failures - 1).min(5)).min(Duration::from_secs(30));
            assert!(delay >= base / 2, "{failures}: {delay:?}");
            assert!(delay <= Duration::from_secs(30), "{failures}: {delay:?}");
        }
    }

    #[tokio::test]
    async fn verifier_debug_output_redacts_cached_access_tokens() {
        let verifier = AzureVerifier::with_endpoints(
            Client::new(),
            "https://management.example",
            "https://login.example",
        );
        verifier.token_cache.lock().await.insert(
            "tenant:client".to_owned(),
            CachedEntraToken {
                access_token: "sensitive-test-token".to_owned(),
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );

        let debug = format!("{verifier:?}");
        assert!(!debug.contains("sensitive-test-token"));
        assert!(debug.contains("[redacted]"));
    }
}
