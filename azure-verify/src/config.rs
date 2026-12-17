use std::env::VarError;
use std::time::Duration;

use anyhow::{bail, Context, Result};

const DEFAULT_VERIFY_INTERVAL_SECS: u64 = 4 * 60;
const MIN_VERIFY_INTERVAL_SECS: u64 = 60;
const DEFAULT_FAST_CAPTURE_VERIFY_INTERVAL_SECS: u64 = 15;
const MIN_FAST_CAPTURE_VERIFY_INTERVAL_SECS: u64 = 5;
const DEPLOYMENT_VERIFY_INTERVAL_SECS: u64 = 60;
const CAPTURE_FRESHNESS_SLACK_SECS: u64 = 60;
const MIN_CHANGE_HISTORY_WINDOW_SECS: u64 = 60 * 60;
const CHANGE_HISTORY_MARGIN_SECS: u64 = 30 * 60;
// Retained for environment compatibility; staleness deadlines, not this
// threshold, determine when a worker must stop after transient failures.
const DEFAULT_TRANSIENT_FAILURE_LIMIT: u32 = 3;
const MIN_TRANSIENT_FAILURE_LIMIT: u32 = 1;
const VERIFY_INTERVAL_ENV: &str = "GM_AZURE_VERIFY_INTERVAL_SECS";
const FAST_CAPTURE_VERIFY_INTERVAL_ENV: &str = "GM_AZURE_FAST_VERIFY_INTERVAL_SECS";
const TRANSIENT_FAILURE_LIMIT_ENV: &str = "GM_AZURE_VERIFY_TRANSIENT_FAILURE_LIMIT";

/// Which upstream a verified Azure account backs. The owner-capture checks are
/// shared; what differs is the account kind, the endpoint suffix, and whether
/// Azure's RAI content filter is the mechanism that governs streaming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AzureProvider {
    /// `OPENAI_UPSTREAM=azure` — Azure `OpenAI`.
    OpenAi,
    /// `ANTHROPIC_UPSTREAM=foundry` — Claude on Microsoft Foundry.
    Foundry,
}

impl AzureProvider {
    /// How the provider is named in operator-facing output.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::OpenAi => "Azure OpenAI",
            Self::Foundry => "Microsoft Foundry",
        }
    }

    /// ARM model format served by this adapter.
    #[must_use]
    pub(crate) fn model_format(self) -> &'static str {
        match self {
            Self::OpenAi => "OpenAI",
            Self::Foundry => "Anthropic",
        }
    }
}

/// One Azure account to verify: where its data plane lives, and the ARM
/// service-principal coordinates to read its control plane with.
///
/// `attestd` builds this from the CVM's env; `gmcli doctor` builds it from the
/// operator's `~/.gmcli/config.json` — the same fields either way, because both
/// come from the same `gmcli set-api-keys` run.
#[derive(Debug, Clone)]
pub struct AzureVerifyConfig {
    pub provider: AzureProvider,
    pub endpoint: String,
    pub tenant_id: String,
    pub subscription_id: String,
    pub resource_group: String,
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PeriodicAzureVerifySettings {
    /// Full owner-capture sweep interval, including Activity Log history.
    pub(crate) interval: Duration,
    /// Direct account capture settings interval.
    pub(crate) fast_capture_interval: Duration,
    pub(crate) deployment_interval: Duration,
    pub(crate) transient_failure_limit: u32,
}

impl AzureVerifyConfig {
    fn openai_from_env() -> Result<Self> {
        Ok(Self {
            provider: AzureProvider::OpenAi,
            endpoint: required_env("AZURE_OPENAI_ENDPOINT")?,
            tenant_id: required_env("AZURE_TENANT_ID")?,
            subscription_id: required_env("AZURE_SUBSCRIPTION_ID")?,
            resource_group: required_env("AZURE_RESOURCE_GROUP")?,
            client_id: required_env("AZURE_CLIENT_ID")?,
            client_secret: required_env("AZURE_CLIENT_SECRET")?,
        })
    }

    /// Foundry carries its own ARM coordinates rather than reusing the Azure
    /// `OpenAI` ones: a miner may hold the Foundry account in a different tenant,
    /// subscription, resource group, or under a different service principal
    /// than an Azure `OpenAI` account on the same worker.
    fn foundry_from_env() -> Result<Self> {
        Ok(Self {
            provider: AzureProvider::Foundry,
            endpoint: required_env("AZURE_FOUNDRY_ENDPOINT")?,
            tenant_id: required_env("AZURE_FOUNDRY_TENANT_ID")?,
            subscription_id: required_env("AZURE_FOUNDRY_SUBSCRIPTION_ID")?,
            resource_group: required_env("AZURE_FOUNDRY_RESOURCE_GROUP")?,
            client_id: required_env("AZURE_FOUNDRY_CLIENT_ID")?,
            client_secret: required_env("AZURE_FOUNDRY_CLIENT_SECRET")?,
        })
    }
}

/// Every Azure account this worker's upstream selectors put in the request
/// path. A worker may run both (`ANTHROPIC_UPSTREAM=foundry` alongside
/// `OPENAI_UPSTREAM=azure`); each is verified independently and either one
/// failing is fatal.
///
/// # Errors
/// Returns an error when a selected upstream is missing a required env var.
pub(crate) fn configured_targets_from_env() -> Result<Vec<AzureVerifyConfig>> {
    let mut targets = Vec::new();
    if upstream("ANTHROPIC_UPSTREAM") == "foundry" {
        targets.push(AzureVerifyConfig::foundry_from_env()?);
    }
    if upstream("OPENAI_UPSTREAM") == "azure" {
        targets.push(AzureVerifyConfig::openai_from_env()?);
    }
    Ok(targets)
}

fn upstream(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| "direct".to_owned())
}

impl PeriodicAzureVerifySettings {
    pub(crate) fn from_env() -> Result<Self> {
        let interval_secs = env_u64_at_least(
            VERIFY_INTERVAL_ENV,
            DEFAULT_VERIFY_INTERVAL_SECS,
            MIN_VERIFY_INTERVAL_SECS,
        )?;
        let fast_capture_interval_secs = env_u64_at_least(
            FAST_CAPTURE_VERIFY_INTERVAL_ENV,
            DEFAULT_FAST_CAPTURE_VERIFY_INTERVAL_SECS,
            MIN_FAST_CAPTURE_VERIFY_INTERVAL_SECS,
        )?;
        let transient_failure_limit = env_u32_at_least(
            TRANSIENT_FAILURE_LIMIT_ENV,
            DEFAULT_TRANSIENT_FAILURE_LIMIT,
            MIN_TRANSIENT_FAILURE_LIMIT,
        )?;
        Ok(Self {
            interval: Duration::from_secs(interval_secs),
            fast_capture_interval: Duration::from_secs(fast_capture_interval_secs),
            deployment_interval: Duration::from_secs(DEPLOYMENT_VERIFY_INTERVAL_SECS),
            transient_failure_limit,
        })
    }

    pub(crate) fn capture_freshness_window(self) -> Duration {
        self.interval
            .saturating_mul(2)
            .saturating_add(Duration::from_secs(CAPTURE_FRESHNESS_SLACK_SECS))
    }

    pub(crate) fn fast_capture_freshness_window(self) -> Duration {
        self.fast_capture_interval
            .saturating_mul(2)
            .saturating_add(Duration::from_secs(CAPTURE_FRESHNESS_SLACK_SECS))
    }

    pub(crate) fn change_history_window(self) -> Duration {
        Duration::from_secs(MIN_CHANGE_HISTORY_WINDOW_SECS).max(
            self.capture_freshness_window()
                .saturating_add(Duration::from_secs(CHANGE_HISTORY_MARGIN_SECS)),
        )
    }
}

pub(crate) fn required_env(name: &str) -> Result<String> {
    let value = std::env::var(name).with_context(|| format!("{name} must be set"))?;
    if value.trim().is_empty() {
        bail!("{name} must not be empty");
    }
    Ok(value)
}

pub(crate) fn env_u64_at_least(name: &str, default: u64, minimum: u64) -> Result<u64> {
    match std::env::var(name) {
        Ok(value) => {
            let parsed = value
                .parse::<u64>()
                .with_context(|| format!("{name} must be an integer number of seconds"))?;
            if parsed < minimum {
                tracing::warn!(
                    name,
                    configured = parsed,
                    minimum,
                    "Azure verification interval below minimum; using minimum",
                );
                Ok(minimum)
            } else {
                Ok(parsed)
            }
        }
        Err(VarError::NotPresent) => Ok(default),
        Err(err) => Err(err).with_context(|| format!("read {name}")),
    }
}

pub(crate) fn env_u32_at_least(name: &str, default: u32, minimum: u32) -> Result<u32> {
    match std::env::var(name) {
        Ok(value) => {
            let parsed = value
                .parse::<u32>()
                .with_context(|| format!("{name} must be a positive integer"))?;
            if parsed < minimum {
                tracing::warn!(
                    name,
                    configured = parsed,
                    minimum,
                    "Azure verification transient failure limit below minimum; using minimum",
                );
                Ok(minimum)
            } else {
                Ok(parsed)
            }
        }
        Err(VarError::NotPresent) => Ok(default),
        Err(err) => Err(err).with_context(|| format!("read {name}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_history_window_has_a_sixty_minute_floor() {
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(4 * 60),
            fast_capture_interval: Duration::from_secs(15),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        assert_eq!(
            settings.change_history_window(),
            Duration::from_secs(60 * 60)
        );
    }

    #[test]
    fn change_history_window_tracks_capture_freshness_plus_thirty_minutes() {
        let settings = PeriodicAzureVerifySettings {
            interval: Duration::from_secs(20 * 60),
            fast_capture_interval: Duration::from_secs(15),
            deployment_interval: Duration::from_secs(60),
            transient_failure_limit: 3,
        };
        assert_eq!(
            settings.change_history_window(),
            Duration::from_secs(70 * 60 + 60)
        );
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "the test fails directly if environment parsing regresses"
    )]
    fn fast_capture_interval_env_uses_its_five_second_floor() {
        let previous = [
            (
                FAST_CAPTURE_VERIFY_INTERVAL_ENV,
                std::env::var_os(FAST_CAPTURE_VERIFY_INTERVAL_ENV),
            ),
            (VERIFY_INTERVAL_ENV, std::env::var_os(VERIFY_INTERVAL_ENV)),
            (
                TRANSIENT_FAILURE_LIMIT_ENV,
                std::env::var_os(TRANSIENT_FAILURE_LIMIT_ENV),
            ),
        ];
        std::env::set_var(FAST_CAPTURE_VERIFY_INTERVAL_ENV, "1");
        std::env::set_var(VERIFY_INTERVAL_ENV, "240");
        std::env::set_var(TRANSIENT_FAILURE_LIMIT_ENV, "3");

        let settings = PeriodicAzureVerifySettings::from_env()
            .expect("a fast interval below the floor must be clamped");

        for (name, value) in previous {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        assert_eq!(settings.fast_capture_interval, Duration::from_secs(5));
    }
}
