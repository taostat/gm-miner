//! Read-only AWS Bedrock account verification shared by the operator doctor
//! and the runtime gate.

mod bindings;
mod error;
mod history;
mod signing;
pub mod strict_json;
mod sts;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::Duration,
};

use anyhow::{Context as _, Result};
use error::{classify, is_permission_denial};
use futures_util::StreamExt as _;
use reqwest::{header::HeaderValue, Client, Method, StatusCode, Url};
use serde_json::Value;
use sts::parse_identity as parse_sts_identity;

pub use bindings::{
    parse_bindings_v1, parse_bindings_v2, runtime_verification_inputs, BedrockApiFormat,
    BedrockBindingEndpoint, BedrockBindingV2, BedrockBindingsV2, RegionVerificationInputs,
    BEDROCK_BINDINGS_PATH, BEDROCK_MANTLE_BINDINGS_PATH, MAX_MODEL_BINDINGS,
};
pub use error::{classify_verification_error, VerificationError, VerificationFailureKind};
pub use history::{
    runtime_boot_history_anchor, BedrockHistoryAudit, BedrockHistoryAuditReport,
    BedrockHistoryEvent, BedrockHistoryPoll, BedrockHistoryReadError, CLOUDTRAIL_HISTORY_LOOKBACK,
    VERIFY_OVERLAP,
};
pub use signing::{sign_request, sign_request_with_payload_checksum, SigningRequest};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MAX_MODEL_ID_BYTES: usize = 256;
const DENIAL_BODY_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PAGES: usize = 100;
const KNOWN_LOGGING_FIELDS: &[&str] = &[
    "audioDataDeliveryEnabled",
    "cloudWatchConfig",
    "embeddingDataDeliveryEnabled",
    "imageDataDeliveryEnabled",
    "s3Config",
    "textDataDeliveryEnabled",
    "videoDataDeliveryEnabled",
];

/// AWS IAM user credentials used for both serving and account verification.
/// The secret is intentionally omitted from Debug output and audit results.
pub struct BedrockCredentials {
    access_key_id: String,
    secret_access_key: String,
}

impl BedrockCredentials {
    #[must_use]
    pub fn new(access_key_id: impl Into<String>, secret_access_key: impl Into<String>) -> Self {
        Self {
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
        }
    }

    #[must_use]
    pub fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    #[must_use]
    pub fn secret_access_key(&self) -> &str {
        &self.secret_access_key
    }
}

/// One policy violation, with a remediation suitable for operator output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockFinding {
    pub check: &'static str,
    pub message: String,
    pub fix: String,
    pub selector: Option<String>,
}

/// A read that needs retrying before the account can be fully verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockTransient {
    pub check: &'static str,
    pub message: String,
}

/// Reports an incomplete check while the sweep continues. History also
/// reports each throttle before retrying the lookup.
pub type OnIncomplete<'a> = dyn Fn() + Send + Sync + 'a;

/// How a gate sweep runs: whether it stops at the first finding, and whom
/// it tells, once, that a check call could not complete. The report is made
/// after each call rather than at the end, so the caller can close the
/// region while the rest of the sweep runs.
pub(crate) struct Gate<'a> {
    fail_fast: bool,
    on_incomplete: &'a OnIncomplete<'a>,
    reported: AtomicBool,
}

impl<'a> Gate<'a> {
    pub(crate) fn new(fail_fast: bool, on_incomplete: &'a OnIncomplete<'a>) -> Self {
        Self {
            fail_fast,
            on_incomplete,
            reported: AtomicBool::new(false),
        }
    }

    /// Called after each check call. An incomplete call does not stop the
    /// sweep, because a later finding must still be found.
    fn stops(&self, audit: &BedrockAudit) -> bool {
        if !audit.transient_errors.is_empty() {
            self.report();
        }
        self.fail_fast && !audit.findings.is_empty()
    }

    /// Tells the caller, the first time only, that a call could not complete.
    pub(crate) fn report(&self) {
        if !self.reported.swap(true, Ordering::Relaxed) {
            (self.on_incomplete)();
        }
    }
}

/// Results collected by a complete regional account sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockAudit {
    pub account_id: Option<String>,
    pub principal_arn: Option<String>,
    pub region: String,
    pub findings: Vec<BedrockFinding>,
    pub transient_errors: Vec<BedrockTransient>,
    pub swept_completely: bool,
}

impl BedrockAudit {
    #[must_use]
    pub fn new(region: impl Into<String>) -> Self {
        Self {
            account_id: None,
            principal_arn: None,
            region: region.into(),
            findings: Vec::new(),
            transient_errors: Vec::new(),
            swept_completely: true,
        }
    }

    #[must_use]
    pub fn passed(&self) -> bool {
        self.findings.is_empty() && self.transient_errors.is_empty() && self.swept_completely
    }

    fn finish(&mut self) {
        self.swept_completely = self.transient_errors.is_empty();
    }

    /// A finding always wins over a later transient failure. When there are no
    /// findings, an incomplete sweep stays retryable.
    fn into_result(self) -> Result<()> {
        if !self.findings.is_empty() {
            let mut messages = self
                .findings
                .iter()
                .map(|finding| {
                    format!(
                        "{}: {} Fix: {}",
                        finding.check, finding.message, finding.fix
                    )
                })
                .collect::<Vec<_>>();
            if !self.transient_errors.is_empty() {
                messages.push(format!(
                    "The sweep was incomplete: {}",
                    self.transient_errors
                        .iter()
                        .map(|error| format!("{}: {}", error.check, error.message))
                        .collect::<Vec<_>>()
                        .join("; ")
                ));
            }
            return Err(VerificationError::Findings(messages.join("\n")).into());
        }
        if !self.transient_errors.is_empty() {
            let message = self
                .transient_errors
                .iter()
                .map(|error| format!("{}: {}", error.check, error.message))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(VerificationError::Incomplete(message).into());
        }
        Ok(())
    }
}

/// Endpoints can be overridden by tests; production uses AWS regional
/// endpoints and the commercial AWS Organizations endpoint.
#[derive(Clone)]
struct Endpoints {
    bedrock: Option<String>,
    bedrock_runtime: Option<String>,
    sts: Option<String>,
    organizations: Option<String>,
    cloudtrail: Option<String>,
}

#[derive(Clone, Copy)]
enum ModelEchoProbe {
    ChatCompletion,
    AnthropicMessages,
}

impl ModelEchoProbe {
    // Match the unary usage requirements of the two serving adapters.
    fn valid_usage(self, usage: &Value) -> bool {
        let count = |name: &str| usage.get(name).and_then(Value::as_u64);
        match self {
            Self::AnthropicMessages => {
                count("input_tokens").is_some() && count("output_tokens").is_some()
            }
            Self::ChatCompletion => count("prompt_tokens")
                .and_then(|prompt| prompt.checked_add(count("completion_tokens")?))
                .is_some_and(|total| {
                    usage
                        .get("total_tokens")
                        .is_none_or(|value| value.as_u64() == Some(total))
                }),
        }
    }
}

fn has_explicit_error(value: &Value) -> bool {
    value.get("type").and_then(Value::as_str) == Some("error")
        || value.get("error").is_some_and(|error| !error.is_null())
}

/// Read-only Bedrock verifier. A verifier instance caches the STS account
/// observed for each access key so later sweeps cannot silently switch that
/// credential to another account.
pub struct BedrockVerifier {
    client: Client,
    endpoints: Endpoints,
    account_id_pins: Mutex<HashMap<String, String>>,
    read_denial_body: bool,
}

impl BedrockVerifier {
    /// Build a verifier with HTTPS-only AWS endpoints and a ten-second request
    /// timeout.
    ///
    /// # Errors
    /// Returns an error if the HTTP client cannot be initialized.
    pub fn new() -> Result<Self> {
        let client = build_verifier_client(Duration::from_secs(10), true)?;
        Ok(Self::with_client_and_endpoints(
            client,
            Endpoints {
                bedrock: None,
                bedrock_runtime: None,
                sts: None,
                organizations: None,
                cloudtrail: None,
            },
        ))
    }

    fn with_client_and_endpoints(client: Client, endpoints: Endpoints) -> Self {
        Self {
            client,
            endpoints,
            account_id_pins: Mutex::new(HashMap::new()),
            read_denial_body: true,
        }
    }

    /// Refuse a serving check as soon as the status or headers establish
    /// a denial. Doctor can wait for the body for additional diagnostics.
    #[must_use]
    pub fn for_runtime(mut self) -> Self {
        self.read_denial_body = false;
        self
    }

    /// Audit a region using the retention modes shared by its active Runtime bindings.
    ///
    /// # Errors
    /// Returns an error if `region` is invalid or an endpoint cannot be constructed.
    pub async fn audit_region_with_retention_modes(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        selectors: &[String],
        allowed_retention_modes: &[&str],
    ) -> Result<BedrockAudit> {
        let on_incomplete = || {};
        let gate = Gate::new(false, &on_incomplete);
        self.audit_region(
            credentials,
            region,
            selectors,
            allowed_retention_modes,
            None,
            &gate,
        )
        .await
    }

    /// Audit a Runtime region with the selector regions from its binding rows.
    ///
    /// # Errors
    /// Returns an error if `region` is invalid or an endpoint cannot be constructed.
    pub async fn audit_region_with_binding_inputs(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        inputs: &RegionVerificationInputs,
    ) -> Result<BedrockAudit> {
        let on_incomplete = || {};
        let gate = Gate::new(false, &on_incomplete);
        self.audit_region(
            credentials,
            region,
            &inputs.selectors,
            &inputs.retention_mode_refs(),
            Some(&inputs.selector_verify_regions),
            &gate,
        )
        .await
    }

    async fn audit_region(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        selectors: &[String],
        allowed_retention_modes: &[&str],
        selector_verify_regions: Option<&BTreeMap<String, Vec<Vec<String>>>>,
        gate: &Gate<'_>,
    ) -> Result<BedrockAudit> {
        if !valid_region(region) {
            return Err(VerificationError::InvalidRegion.into());
        }
        let mut audit = BedrockAudit::new(region);

        self.check_identity(credentials, region, &mut audit).await;
        if gate.stops(&audit) {
            return Ok(audit);
        }
        self.check_logging(credentials, region, &mut audit).await;
        if gate.stops(&audit) {
            return Ok(audit);
        }
        self.check_account_retention(credentials, region, allowed_retention_modes, &mut audit)
            .await;
        if gate.stops(&audit) {
            return Ok(audit);
        }
        self.check_retention_storage(credentials, region, &mut audit, gate)
            .await;
        if gate.stops(&audit) {
            return Ok(audit);
        }
        self.check_trusted_access(credentials, region, &mut audit, gate)
            .await;
        if gate.stops(&audit) {
            return Ok(audit);
        }
        self.check_default_project(
            credentials,
            region,
            allowed_retention_modes,
            &mut audit,
            gate,
        )
        .await;
        if gate.stops(&audit) {
            return Ok(audit);
        }
        self.check_enforced_guardrails(credentials, region, &mut audit, gate)
            .await;
        if gate.stops(&audit) {
            return Ok(audit);
        }
        self.check_effective_policy(credentials, &mut audit).await;
        if gate.stops(&audit) {
            return Ok(audit);
        }
        self.check_inference_profiles(
            credentials,
            selectors,
            selector_verify_regions,
            &mut audit,
            gate,
        )
        .await;
        gate.stops(&audit);

        if !gate.fail_fast || audit.findings.is_empty() {
            audit.finish();
        }
        Ok(audit)
    }

    /// Verify a region using the retention modes shared by its active Runtime bindings.
    ///
    /// # Errors
    /// Returns an error for a finding, incomplete sweep, invalid region, or invalid endpoint.
    pub async fn verify_region_with_retention_modes(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        selectors: &[String],
        allowed_retention_modes: &[&str],
        on_incomplete: &OnIncomplete<'_>,
    ) -> Result<()> {
        let gate = Gate::new(true, on_incomplete);
        self.audit_region(
            credentials,
            region,
            selectors,
            allowed_retention_modes,
            None,
            &gate,
        )
        .await?
        .into_result()
    }

    /// Verify a Runtime region using the complete selector data from its binding rows.
    ///
    /// # Errors
    /// Returns an error for a finding, incomplete sweep, invalid region, or invalid endpoint.
    pub async fn verify_region_with_binding_inputs(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        inputs: &RegionVerificationInputs,
        on_incomplete: &OnIncomplete<'_>,
    ) -> Result<()> {
        let gate = Gate::new(true, on_incomplete);
        self.audit_region(
            credentials,
            region,
            &inputs.selectors,
            &inputs.retention_mode_refs(),
            Some(&inputs.selector_verify_regions),
            &gate,
        )
        .await?
        .into_result()
    }

    /// Verify invocation logging and account retention against the active Runtime bindings.
    ///
    /// # Errors
    /// Returns an error for an unsafe setting, an incomplete read, an invalid region, or an invalid endpoint.
    pub async fn verify_capture_settings_with_retention_modes(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        allowed_retention_modes: &[&str],
        on_incomplete: &OnIncomplete<'_>,
    ) -> Result<()> {
        let gate = Gate::new(true, on_incomplete);
        if !valid_region(region) {
            return Err(VerificationError::InvalidRegion.into());
        }
        let mut audit = BedrockAudit::new(region);
        self.check_logging(credentials, region, &mut audit).await;
        if !gate.stops(&audit) {
            self.check_account_retention(credentials, region, allowed_retention_modes, &mut audit)
                .await;
            gate.stops(&audit);
        }
        audit.finish();
        audit.into_result()
    }

    /// Send the one-token Chat Completions probe used by `gmcli doctor` and
    /// return the raw response model identifier after validating token usage.
    ///
    /// # Errors
    /// Returns an error when the signed request fails, the response is
    /// unsuccessful, or the response has no string `model` field.
    pub async fn chat_completion_model_echo(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        selector: &str,
    ) -> Result<String> {
        self.model_echo(
            credentials,
            region,
            selector,
            ModelEchoProbe::ChatCompletion,
        )
        .await
    }

    /// Send the one-token Anthropic Messages probe used by `gmcli doctor` and
    /// return the raw response model identifier after validating token usage.
    ///
    /// # Errors
    /// Returns an error when the signed request fails, the response is
    /// unsuccessful, or the response has no string `model` field.
    pub async fn anthropic_messages_model_echo(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        selector: &str,
    ) -> Result<String> {
        self.model_echo(
            credentials,
            region,
            selector,
            ModelEchoProbe::AnthropicMessages,
        )
        .await
    }

    async fn model_echo(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        selector: &str,
        probe: ModelEchoProbe,
    ) -> Result<String> {
        if !valid_region(region) {
            return Err(VerificationError::InvalidRegion.into());
        }
        if !valid_runtime_selector(selector) {
            return Err(VerificationError::InvalidSelector.into());
        }
        let (url, body, headers) = match probe {
            ModelEchoProbe::ChatCompletion => (
                self.bedrock_runtime_endpoint(region)?,
                serde_json::json!({
                    "model": selector,
                    "messages": [{"role": "user", "content": "Reply with OK."}],
                    "max_completion_tokens": 1,
                    "stream": false,
                })
                .to_string(),
                vec![("content-type".to_owned(), "application/json".to_owned())],
            ),
            ModelEchoProbe::AnthropicMessages => (
                self.anthropic_runtime_endpoint(region)?,
                serde_json::json!({
                    "model": selector,
                    "max_tokens": 1,
                    "messages": [{"role": "user", "content": "Reply with OK."}],
                    "stream": false,
                })
                .to_string(),
                vec![
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("anthropic-version".to_owned(), "2023-06-01".to_owned()),
                ],
            ),
        };
        let response = self
            .request(
                credentials,
                AwsRequest {
                    method: Method::POST,
                    url,
                    signing_region: region,
                    service: "bedrock",
                    headers,
                    body: body.as_bytes(),
                },
            )
            .await?;
        if response.failed(false) {
            return Err(http_error(
                response.status,
                &response.body,
                false,
                response.error_type.as_deref(),
            )
            .into());
        }
        let value: Value =
            strict_json::parse_unique_json(&response.body).map_err(VerificationError::Decode)?;
        if has_explicit_error(&value) {
            return Err(match probe {
                ModelEchoProbe::ChatCompletion => VerificationError::MalformedChatCompletion,
                ModelEchoProbe::AnthropicMessages => VerificationError::MalformedAnthropicMessages,
            }
            .into());
        }
        if !value
            .get("usage")
            .is_some_and(|usage| probe.valid_usage(usage))
        {
            return Err(VerificationError::Incomplete(
                "the inference probe did not return valid token usage".to_owned(),
            )
            .into());
        }
        let model = value
            .get("model")
            .and_then(Value::as_str)
            .filter(|model| !model.is_empty())
            .map(str::to_owned);
        model.ok_or_else(|| match probe {
            ModelEchoProbe::ChatCompletion => VerificationError::MalformedChatCompletion.into(),
            ModelEchoProbe::AnthropicMessages => {
                VerificationError::MalformedAnthropicMessages.into()
            }
        })
    }

    async fn check_identity(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        audit: &mut BedrockAudit,
    ) {
        let body = b"Action=GetCallerIdentity&Version=2011-06-15";
        let response = match self.sts_endpoint(region) {
            Ok(endpoint) => {
                self.request(
                    credentials,
                    AwsRequest {
                        method: Method::POST,
                        url: endpoint,
                        signing_region: region,
                        service: "sts",
                        headers: vec![(
                            "content-type".to_owned(),
                            "application/x-www-form-urlencoded; charset=utf-8".to_owned(),
                        )],
                        body,
                    },
                )
                .await
            }
            Err(error) => Err(error),
        };
        match response.and_then(|response| {
            if response.failed(true) {
                return Err(http_error(
                    response.status,
                    &response.body,
                    true,
                    response.error_type.as_deref(),
                ));
            }
            parse_sts_identity(&response.body)
        }) {
            Ok((account_id, principal_arn)) => {
                audit.account_id = Some(account_id.clone());
                audit.principal_arn = Some(principal_arn);
                match self.account_id_pins.lock() {
                    Ok(mut pinned) => match pinned.get(&credentials.access_key_id) {
                        Some(expected) if expected != &account_id => audit.findings.push(
                            BedrockFinding {
                                check: "C0",
                                message: format!(
                                    "the verification access key now identifies account {}, but it was previously associated with {}",
                                    account_suffix(&account_id),
                                    account_suffix(expected)
                                ),
                                fix: "restore the IAM user access key for the original Bedrock account".to_owned(),
                                selector: None,
                            },
                        ),
                        Some(_) => {}
                        None => {
                            pinned.insert(credentials.access_key_id.clone(), account_id);
                        }
                    },
                    Err(_) => audit.transient_errors.push(BedrockTransient {
                        check: "C0",
                        message: "the account identity cache is unavailable; retry verification".to_owned(),
                    }),
                }
            }
            Err(error) => record_error(
                audit,
                "C0",
                error,
                "Check that the IAM user's access key is active and belongs to the intended Bedrock account.",
            ),
        }
    }

    async fn check_logging(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        audit: &mut BedrockAudit,
    ) {
        let result = self
            .bedrock_json(
                credentials,
                region,
                Method::GET,
                "/logging/modelinvocations",
                None,
            )
            .await;
        let value = match result {
            Ok(value) => value,
            Err(error) => {
                record_error(
                    audit,
                    "C1",
                    error,
                    format!("Check the IAM policy for bedrock:GetModelInvocationLoggingConfiguration in {region}."),
                );
                return;
            }
        };
        let Some(root) = value.as_object() else {
            add_finding(
                audit,
                "C1",
                "the invocation logging response is not an object",
                logging_fix(region),
                None,
            );
            return;
        };
        if let Some(unknown) = unknown_keys(root, &["loggingConfig"]) {
            add_finding(
                audit,
                "C1",
                format!("unknown invocation logging response field {unknown}"),
                logging_fix(region),
                None,
            );
        }
        let Some(config) = root.get("loggingConfig") else {
            return;
        };
        if config.is_null() {
            return;
        }
        let Some(config) = config.as_object() else {
            add_finding(
                audit,
                "C1",
                "the invocation logging configuration has an unknown shape",
                logging_fix(region),
                None,
            );
            return;
        };
        for key in config.keys() {
            if !KNOWN_LOGGING_FIELDS.contains(&key.as_str()) {
                add_finding(
                    audit,
                    "C1",
                    format!("unknown invocation logging setting {key}"),
                    logging_fix(region),
                    None,
                );
            }
        }
        for destination in ["s3Config", "cloudWatchConfig"] {
            if config
                .get(destination)
                .is_some_and(|destination| !destination.is_null())
            {
                add_finding(
                    audit,
                    "C1",
                    format!("invocation logging destination {destination} is configured"),
                    logging_fix(region),
                    None,
                );
            }
        }
    }

    async fn check_account_retention(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        allowed_retention_modes: &[&str],
        audit: &mut BedrockAudit,
    ) {
        if !valid_retention_modes(allowed_retention_modes) {
            add_finding(
                audit,
                "C2",
                "the Runtime bindings for this region have no shared supported data-retention mode",
                retention_modes_fix(region, allowed_retention_modes),
                None,
            );
            return;
        }
        match self
            .bedrock_json(credentials, region, Method::GET, "/data-retention", None)
            .await
        {
            Ok(value) => match value.get("mode").and_then(Value::as_str) {
                Some(mode) if allowed_retention_modes.contains(&mode) => {}
                Some(mode) => add_finding(
                    audit,
                    "C2",
                    format!(
                        "the account data-retention mode is {mode}; allowed mode(s) are {}",
                        retention_modes_label(allowed_retention_modes)
                    ),
                    retention_modes_fix(region, allowed_retention_modes),
                    None,
                ),
                None => add_finding(
                    audit,
                    "C2",
                    format!(
                        "the account data-retention mode is missing or unknown; allowed mode(s) are {}",
                        retention_modes_label(allowed_retention_modes)
                    ),
                    retention_modes_fix(region, allowed_retention_modes),
                    None,
                ),
            },
            Err(error) => record_error(
                audit,
                "C2",
                error,
                format!("Check the IAM policy for bedrock:GetAccountDataRetention in {region}."),
            ),
        }
    }

    async fn check_retention_storage(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        audit: &mut BedrockAudit,
        gate: &Gate<'_>,
    ) {
        for provider in ["anthropic", "openai"] {
            let path = format!("/v1/data_retention/storage/{provider}");
            match self
                .bedrock_json(credentials, region, Method::GET, &path, None)
                .await
            {
                Ok(_) => add_finding(
                    audit,
                    "C3",
                    format!("account data-retention storage is configured for {provider}"),
                    format!("aws bedrock delete-account-data-retention-storage --model-provider {provider} --region {region}"),
                    None,
                ),
                Err(error)
                    if error.is_absence_response(
                        StatusCode::NOT_FOUND,
                        "ResourceNotFoundException",
                    ) => {}
                Err(error) => record_error(
                    audit,
                    "C3",
                    error,
                    format!("Check the IAM policy for bedrock:GetAccountDataRetentionStorage in {region}."),
                ),
            }
            if gate.stops(audit) {
                return;
            }
        }
    }

    async fn check_trusted_access(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        audit: &mut BedrockAudit,
        gate: &Gate<'_>,
    ) {
        let stop = self
            .audit_json_pages(
                credentials,
                "/trusted-access-programs",
                audit,
                gate,
                audit_trusted_access_page,
            )
            .await;
        if !matches!(&stop, PaginationStop::Finding) {
            record_pagination_stop(
                audit,
                "C4",
                stop,
                format!("Check the IAM policy for bedrock:ListTrustedAccessPrograms in {region}."),
            );
        }
    }

    async fn check_default_project(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        allowed_retention_modes: &[&str],
        audit: &mut BedrockAudit,
        gate: &Gate<'_>,
    ) {
        if !self
            .find_default_project(credentials, region, allowed_retention_modes, audit, gate)
            .await
        {
            return;
        }
        self.check_default_project_retention(credentials, region, allowed_retention_modes, audit)
            .await;
    }

    async fn find_default_project(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        allowed_retention_modes: &[&str],
        audit: &mut BedrockAudit,
        gate: &Gate<'_>,
    ) -> bool {
        let mut found_default = false;
        let mut list_shape_valid = true;
        let stop = self
            .audit_json_pages(credentials, "/projects", audit, gate, |value, audit| {
                audit_default_project_page(
                    value,
                    audit,
                    allowed_retention_modes,
                    &mut found_default,
                    &mut list_shape_valid,
                );
            })
            .await;
        let stopped_on_finding = matches!(&stop, PaginationStop::Finding);
        let list_complete = matches!(&stop, PaginationStop::Complete);
        if !stopped_on_finding {
            record_pagination_stop(
                audit,
                "C5",
                stop,
                format!(
                    "Check the IAM policy for bedrock:ListProjects and bedrock:GetProject in {region}."
                ),
            );
        }
        if stopped_on_finding || !list_complete || !list_shape_valid {
            return false;
        }
        if !found_default {
            add_finding(
                audit,
                "C5",
                "the default Bedrock project was not returned by ListProjects",
                default_project_fix(region, allowed_retention_modes),
                None,
            );
            return false;
        }
        true
    }

    async fn check_default_project_retention(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        allowed_retention_modes: &[&str],
        audit: &mut BedrockAudit,
    ) {
        let value = match self
            .bedrock_json(credentials, region, Method::GET, "/projects/default", None)
            .await
        {
            Ok(value) => value,
            Err(error) => {
                record_error(
                    audit,
                    "C5",
                    error,
                    format!("Check the IAM policy for bedrock:GetProject in {region}."),
                );
                return;
            }
        };
        let Some(project) = value.as_object() else {
            add_finding(
                audit,
                "C5",
                "the default-project response is not an object",
                default_project_fix(region, allowed_retention_modes),
                None,
            );
            return;
        };
        if project.get("id").and_then(Value::as_str) != Some("default") {
            add_finding(
                audit,
                "C5",
                "the GetProject response does not identify the default project",
                default_project_fix(region, allowed_retention_modes),
                None,
            );
            return;
        }
        match project.get("dataRetention") {
            None | Some(Value::Null) => {}
            Some(retention) => match retention.get("mode").and_then(Value::as_str) {
                Some("inherit") => {}
                Some(mode) if allowed_retention_modes.contains(&mode) => {}
                Some(mode) => add_finding(
                    audit,
                    "C5",
                    format!(
                        "the default project's data-retention mode is {mode}; allowed explicit mode(s) are inherit or {}",
                        retention_modes_label(allowed_retention_modes)
                    ),
                    default_project_fix(region, allowed_retention_modes),
                    None,
                ),
                None => add_finding(
                    audit,
                    "C5",
                    format!(
                        "the default project's data-retention mode is unknown; allowed explicit mode(s) are inherit or {}",
                        retention_modes_label(allowed_retention_modes)
                    ),
                    default_project_fix(region, allowed_retention_modes),
                    None,
                ),
            },
        }
    }

    async fn check_enforced_guardrails(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        audit: &mut BedrockAudit,
        gate: &Gate<'_>,
    ) {
        let stop = self
            .audit_json_pages(
                credentials,
                "/enforcedGuardrailsConfiguration",
                audit,
                gate,
                |value, audit| audit_enforced_guardrails_page(value, audit, region),
            )
            .await;
        if !matches!(&stop, PaginationStop::Finding) {
            record_pagination_stop(
                audit,
                "C6",
                stop,
                format!(
                    "Check the IAM policy for bedrock:ListEnforcedGuardrailsConfiguration in {region}."
                ),
            );
        }
    }

    async fn check_effective_policy(
        &self,
        credentials: &BedrockCredentials,
        audit: &mut BedrockAudit,
    ) {
        let Some(account_id) = audit.account_id.as_deref() else {
            audit.transient_errors.push(BedrockTransient {
                check: "C7",
                message: "cannot read the effective Bedrock policy until C0 returns the account ID"
                    .to_owned(),
            });
            return;
        };
        let body = format!(r#"{{"PolicyType":"BEDROCK_POLICY","TargetId":"{account_id}"}}"#);
        let result = match self.organizations_endpoint() {
            Ok(endpoint) => {
                self.request(
                    credentials,
                    AwsRequest {
                        method: Method::POST,
                        url: endpoint,
                        signing_region: "us-east-1",
                        service: "organizations",
                        headers: vec![
                            (
                                "content-type".to_owned(),
                                "application/x-amz-json-1.1".to_owned(),
                            ),
                            (
                                "x-amz-target".to_owned(),
                                "AWSOrganizationsV20161128.DescribeEffectivePolicy".to_owned(),
                            ),
                        ],
                        body: body.as_bytes(),
                    },
                )
                .await
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(response) if !response.failed(false) => match strict_json::parse_unique_json(&response.body) {
                Ok(value) if value.get("EffectivePolicy").is_some() => add_finding(
                    audit,
                    "C7",
                    "an effective BEDROCK_POLICY applies to this account",
                    "Ask the AWS Organizations administrator to detach the Bedrock policy or move this account outside its scope.",
                    None,
                ),
                Ok(_) => add_finding(audit, "C7", "the effective-policy response has an unknown shape", "Review the AWS Organizations Bedrock policy attached to this account.", None),
                Err(error) => record_error(audit, "C7", VerificationError::Decode(error), "Retry the AWS Organizations read after confirming the response is complete."),
            },
            Ok(response) => {
                let error = http_error(
                    response.status,
                    &response.body,
                    false,
                    response.error_type.as_deref(),
                );
                if error.is_absence_response(
                    StatusCode::BAD_REQUEST,
                    "EffectivePolicyNotFoundException",
                ) || error.is_absence_response(
                    StatusCode::BAD_REQUEST,
                    "AWSOrganizationsNotInUseException",
                ) {
                    return;
                }
                record_error(
                    audit,
                    "C7",
                    error,
                    "Check the IAM policy for organizations:DescribeEffectivePolicy and grant this read to the verification IAM user if it is missing.",
                );
            }
            Err(error) => record_error(
                audit,
                "C7",
                error,
                "Check the IAM policy for organizations:DescribeEffectivePolicy and grant this read to the verification IAM user if it is missing.",
            ),
        }
    }

    async fn check_inference_profiles(
        &self,
        credentials: &BedrockCredentials,
        selectors: &[String],
        selector_verify_regions: Option<&BTreeMap<String, Vec<Vec<String>>>>,
        audit: &mut BedrockAudit,
        gate: &Gate<'_>,
    ) {
        let region = audit.region.clone();
        if selectors.is_empty() {
            add_finding(
                audit,
                "C8",
                "no Runtime inference-profile selectors were supplied by the registry",
                "Select a Runtime binding with an active catalog-bound inference profile.",
                None,
            );
            return;
        }
        for selector in selectors {
            if !valid_runtime_selector(selector) {
                add_finding(audit, "C8", format!("the configured inference-profile selector {selector:?} has an unsupported path shape"), "Use the catalog-bound inference-profile ID supplied by the Runtime binding.", Some(selector.clone()));
                if gate.fail_fast {
                    return;
                }
                continue;
            }
            let path = format!("/inference-profiles/{selector}");
            match self.bedrock_json(credentials, &region, Method::GET, &path, None).await {
                Ok(value) => {
                    let id = value.get("inferenceProfileId").and_then(Value::as_str);
                    let kind = value.get("type").and_then(Value::as_str);
                    if id != Some(selector.as_str()) || kind != Some("SYSTEM_DEFINED") {
                        add_finding(
                            audit,
                            "C8",
                            format!("the inference-profile response does not identify {selector} as a SYSTEM_DEFINED profile"),
                            "Use the catalog-bound inference-profile ID supplied by the Runtime binding.",
                            Some(selector.clone()),
                        );
                    }
                    if value.get("status").and_then(Value::as_str) != Some("ACTIVE") {
                        add_finding(
                            audit,
                            "C8",
                            format!("the inference profile {selector} is not ACTIVE or its status is unknown"),
                            "Use an ACTIVE catalog-bound inference profile.",
                            Some(selector.clone()),
                        );
                    }
                    match Self::inference_profile_regions(&value) {
                        Ok(profile_regions) => {
                            let configured_sets = selector_verify_regions
                                .and_then(|regions| regions.get(selector));
                            let missing_regions = profile_regions
                                .iter()
                                .filter(|profile_region| {
                                    !configured_sets.map_or_else(
                                        || profile_region.as_str() == region,
                                        |sets| sets.iter().all(|allowed| allowed.contains(profile_region)),
                                    )
                                })
                                .cloned()
                                .collect::<Vec<_>>();
                            if !missing_regions.is_empty() {
                                let names = missing_regions.join(", ");
                                add_finding(
                                    audit,
                                    "C8",
                                    format!("the inference profile {selector} routes to regions missing from verify_regions: {names}"),
                                    format!("Add {names} to verify_regions for every Runtime binding that uses {selector} from {region}, or select a profile that routes only to covered regions."),
                                    Some(selector.clone()),
                                );
                            }
                        }
                        Err(message) => add_finding(
                            audit,
                            "C8",
                            format!("the inference profile {selector} {message}"),
                            format!("Use an ACTIVE catalog-bound profile with valid regional model ARNs and include each model region in verify_regions for {selector}."),
                            Some(selector.clone()),
                        ),
                    }
                }
                Err(error) => record_error(
                    audit,
                    "C8",
                    error,
                    format!("Check the IAM policy for bedrock:GetInferenceProfile on {selector} in {region}."),
                ),
            }
            if gate.stops(audit) {
                return;
            }
        }
    }

    fn inference_profile_regions(value: &Value) -> Result<BTreeSet<String>, &'static str> {
        let models = value
            .get("models")
            .and_then(Value::as_array)
            .filter(|models| !models.is_empty())
            .ok_or("has an empty or malformed model list")?;
        let mut regions = BTreeSet::new();
        for model in models {
            let model_arn = model
                .get("modelArn")
                .and_then(Value::as_str)
                .ok_or("has an empty or malformed model list")?;
            let region =
                Self::model_arn_region(model_arn).ok_or("has an empty or malformed model list")?;
            regions.insert(region.to_owned());
        }
        Ok(regions)
    }

    fn model_arn_region(arn: &str) -> Option<&str> {
        let mut parts = arn.split(':');
        if parts.next()? != "arn" {
            return None;
        }
        let partition = parts.next()?;
        let service = parts.next()?;
        let region = parts.next()?;
        let account = parts.next()?;
        let resource = parts.next()?;
        for suffix in parts.by_ref().take(2) {
            if suffix.is_empty()
                || suffix.len() > 63
                || !suffix
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return None;
            }
        }
        if parts.next().is_some()
            || !partition.starts_with("aws")
            || !partition
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
            || service != "bedrock"
            || !valid_region(region)
            || (!account.is_empty()
                && (account.len() != 12 || !account.bytes().all(|byte| byte.is_ascii_digit())))
            || !resource
                .split_once('/')
                .is_some_and(|(kind, name)| !kind.is_empty() && !name.is_empty())
        {
            return None;
        }
        Some(region)
    }

    async fn bedrock_json(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        method: Method,
        path: &str,
        query: Option<&str>,
    ) -> std::result::Result<Value, VerificationError> {
        let response = self
            .request(
                credentials,
                AwsRequest {
                    method,
                    url: self.bedrock_endpoint(region, path, query)?,
                    signing_region: region,
                    service: "bedrock",
                    headers: vec![("accept".to_owned(), "application/json".to_owned())],
                    body: b"",
                },
            )
            .await?;
        if response.failed(false) {
            return Err(http_error(
                response.status,
                &response.body,
                false,
                response.error_type.as_deref(),
            ));
        }
        strict_json::parse_unique_json(&response.body).map_err(VerificationError::Decode)
    }

    async fn audit_json_pages<F>(
        &self,
        credentials: &BedrockCredentials,
        path: &str,
        audit: &mut BedrockAudit,
        gate: &Gate<'_>,
        mut audit_page: F,
    ) -> PaginationStop
    where
        F: FnMut(&Value, &mut BedrockAudit),
    {
        let region = audit.region.clone();
        self.bedrock_json_pages_until(credentials, &region, path, |value| {
            let findings_before = audit.findings.len();
            audit_page(value, audit);
            gate.fail_fast && audit.findings.len() > findings_before
        })
        .await
    }

    async fn bedrock_json_pages_until<F>(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        path: &str,
        mut stop_after_page: F,
    ) -> PaginationStop
    where
        F: FnMut(&Value) -> bool,
    {
        let mut value = match self
            .bedrock_json(credentials, region, Method::GET, path, None)
            .await
        {
            Ok(value) => value,
            Err(error) => return PaginationStop::Request(error),
        };
        let mut seen_tokens = Vec::new();
        let mut pages_read = 0;

        loop {
            pages_read += 1;
            if stop_after_page(&value) {
                return PaginationStop::Finding;
            }
            let token = match value.as_object().and_then(|root| root.get("nextToken")) {
                None | Some(Value::Null) => return PaginationStop::Complete,
                Some(Value::String(token)) if !token.is_empty() => token.clone(),
                Some(_) => return PaginationStop::InvalidToken,
            };
            if seen_tokens.iter().any(|previous| previous == &token) {
                return PaginationStop::RepeatedToken;
            }
            seen_tokens.push(token.clone());
            if pages_read == MAX_PAGES {
                return PaginationStop::PageLimit;
            }

            let query = format!("nextToken={}", query_escape(&token));
            value = match self
                .bedrock_json(credentials, region, Method::GET, path, Some(&query))
                .await
            {
                Ok(next) => next,
                Err(error) => return PaginationStop::Request(error),
            };
        }
    }

    async fn request(
        &self,
        credentials: &BedrockCredentials,
        request: AwsRequest<'_>,
    ) -> std::result::Result<Response, VerificationError> {
        let response = self.request_headers(credentials, request).await?;
        self.read_response(response).await
    }

    async fn request_headers(
        &self,
        credentials: &BedrockCredentials,
        request: AwsRequest<'_>,
    ) -> std::result::Result<PendingResponse, VerificationError> {
        let AwsRequest {
            method,
            url,
            signing_region,
            service,
            mut headers,
            body,
        } = request;
        if let Some(host) = url.host_str() {
            let host = match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_owned(),
            };
            headers.push(("host".to_owned(), host));
        }
        let signed = signing::sign_request(&signing::SigningRequest {
            access_key_id: &credentials.access_key_id,
            secret_access_key: &credentials.secret_access_key,
            method: method.as_str(),
            uri: url.as_str(),
            headers: &headers,
            body,
            region: signing_region,
            service,
            time: std::time::SystemTime::now(),
        })
        .map_err(VerificationError::Signing)?;
        let mut request = self.client.request(method, url).body(body.to_vec());
        for (name, value) in signed {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|error| VerificationError::Signing(anyhow::anyhow!(error)))?;
            let value = HeaderValue::from_str(&value)
                .map_err(|error| VerificationError::Signing(anyhow::anyhow!(error)))?;
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(VerificationError::Transport)?;
        let status = response.status();
        let error_type = response
            .headers()
            .get("x-amzn-errortype")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        Ok(PendingResponse {
            response,
            status,
            error_type,
        })
    }

    async fn read_response(
        &self,
        pending: PendingResponse,
    ) -> std::result::Result<Response, VerificationError> {
        let denial = pending.is_definitive_denial();
        let PendingResponse {
            response,
            status,
            error_type,
        } = pending;
        let timeout_fallback = Response {
            status,
            body: Vec::new(),
            error_type: error_type.clone(),
        };
        if denial && !self.read_denial_body {
            return Ok(timeout_fallback);
        }
        let read_body = async move {
            let mut stream = response.bytes_stream();
            let mut body = Vec::new();
            while let Some(chunk) = stream.next().await {
                let chunk = match chunk {
                    Ok(chunk) => chunk,
                    Err(_error) if denial => {
                        return Ok(Response {
                            status,
                            body: Vec::new(),
                            error_type,
                        });
                    }
                    Err(error) => return Err(VerificationError::Body(error)),
                };
                if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                    if denial {
                        return Ok(Response {
                            status,
                            body: Vec::new(),
                            error_type,
                        });
                    }
                    return Err(VerificationError::BodyTooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Response {
                status,
                body,
                error_type,
            })
        };

        if denial {
            match tokio::time::timeout(DENIAL_BODY_TIMEOUT, read_body).await {
                Ok(result) => result,
                Err(_elapsed) => Ok(timeout_fallback),
            }
        } else {
            read_body.await
        }
    }

    fn bedrock_endpoint(
        &self,
        region: &str,
        path: &str,
        query: Option<&str>,
    ) -> std::result::Result<Url, VerificationError> {
        let base = self.endpoints.bedrock.as_deref().map_or_else(
            || format!("https://bedrock.{region}.amazonaws.com"),
            str::to_owned,
        );
        endpoint(&base, path, query)
    }

    fn bedrock_runtime_endpoint(
        &self,
        region: &str,
    ) -> std::result::Result<Url, VerificationError> {
        let base = self.endpoints.bedrock_runtime.as_deref().map_or_else(
            || format!("https://bedrock-runtime.{region}.amazonaws.com"),
            str::to_owned,
        );
        endpoint(&base, "/openai/v1/chat/completions", None)
    }

    fn anthropic_runtime_endpoint(
        &self,
        region: &str,
    ) -> std::result::Result<Url, VerificationError> {
        let base = self.endpoints.bedrock_runtime.as_deref().map_or_else(
            || format!("https://bedrock-runtime.{region}.amazonaws.com"),
            str::to_owned,
        );
        endpoint(&base, "/anthropic/v1/messages", None)
    }

    fn sts_endpoint(&self, region: &str) -> std::result::Result<Url, VerificationError> {
        let base = self.endpoints.sts.as_deref().map_or_else(
            || format!("https://sts.{region}.amazonaws.com/"),
            str::to_owned,
        );
        endpoint(&base, "/", None)
    }

    fn organizations_endpoint(&self) -> std::result::Result<Url, VerificationError> {
        let base = self.endpoints.organizations.as_deref().map_or_else(
            || "https://organizations.us-east-1.amazonaws.com/".to_owned(),
            str::to_owned,
        );
        endpoint(&base, "/", None)
    }
}

fn build_verifier_client(timeout: Duration, https_only: bool) -> Result<Client> {
    let builder = Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    let builder = if https_only {
        builder.https_only(true)
    } else {
        builder
    };
    builder
        .build()
        .context("build Bedrock verification HTTP client")
}

enum PaginationStop {
    Complete,
    Finding,
    InvalidToken,
    RepeatedToken,
    PageLimit,
    Request(VerificationError),
}

struct Response {
    status: StatusCode,
    body: Vec<u8>,
    error_type: Option<String>,
}

impl Response {
    /// A non-success status, or a permission denial in the error-type header
    /// or the body under any status. AWS should never send a denial with a
    /// 2xx, but if one arrives it must not read as a passing check.
    fn failed(&self, xml: bool) -> bool {
        if !self.status.is_success() {
            return true;
        }
        matches!(
            http_error(self.status, &self.body, xml, self.error_type.as_deref()),
            VerificationError::HttpStatus { status, code, body_codes, .. }
                if is_permission_denial(status, code.as_deref(), &body_codes)
        )
    }
}

struct PendingResponse {
    response: reqwest::Response,
    status: StatusCode,
    error_type: Option<String>,
}

impl PendingResponse {
    /// Known from the status line and headers before reading the body, so a
    /// body that stalls cannot turn a denial into a retryable error.
    fn is_definitive_denial(&self) -> bool {
        is_permission_denial(
            self.status,
            self.error_type
                .as_deref()
                .and_then(aws_error_code)
                .as_deref(),
            &[],
        )
    }
}

struct AwsRequest<'a> {
    method: Method,
    url: Url,
    signing_region: &'a str,
    service: &'a str,
    headers: Vec<(String, String)>,
    body: &'a [u8],
}

fn endpoint(
    base: &str,
    path: &str,
    query: Option<&str>,
) -> std::result::Result<Url, VerificationError> {
    let mut url =
        Url::parse(base).map_err(|error| VerificationError::Signing(anyhow::anyhow!(error)))?;
    url.set_path(path);
    url.set_query(query);
    Ok(url)
}

/// Whether a string follows the supported AWS region shape.
#[must_use]
pub fn valid_region(region: &str) -> bool {
    if region.len() > 32 {
        return false;
    }
    let mut parts = region.split('-');
    let Some(prefix) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    let Some(last) = parts.next_back() else {
        return false;
    };
    prefix.len() == 2
        && prefix.bytes().all(|byte| byte.is_ascii_lowercase())
        && second.bytes().all(|byte| byte.is_ascii_lowercase())
        && !second.is_empty()
        && last.len() == 1
        && last.bytes().all(|byte| byte.is_ascii_digit())
        && !last.is_empty()
        && parts.all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_lowercase()))
}

/// Whether a registry model identifier uses the supported ASCII form.
#[must_use]
pub fn valid_model_id(value: &str) -> bool {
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

/// Validate the namespaced selector on a Runtime binding.
#[must_use]
pub fn valid_runtime_selector(value: &str) -> bool {
    let Some((namespace, suffix)) = value.split_once('.') else {
        return false;
    };
    value.len() <= MAX_MODEL_ID_BYTES
        && namespace
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && namespace
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && suffix.split('.').all(valid_model_id)
}

fn xml_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let value = text.split_once(&open)?.1.split_once(&close)?.0;
    Some(
        value
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'"),
    )
}

fn http_error(
    status: StatusCode,
    body: &[u8],
    xml: bool,
    error_type: Option<&str>,
) -> VerificationError {
    let json_body = if xml {
        None
    } else {
        strict_json::parse_unique_json(body).ok()
    };
    let body_codes = if xml {
        std::str::from_utf8(body)
            .ok()
            .and_then(|text| xml_tag(text, "Code"))
            .and_then(|code| aws_error_code(&code))
            .map(|code| vec![code])
            .unwrap_or_default()
    } else {
        json_body
            .as_ref()
            .map_or_else(Vec::new, error_body_codes_from_json)
    };
    let code = error_type
        .and_then(aws_error_code)
        .or_else(|| body_codes.first().cloned());
    let decodable = if xml {
        !body_codes.is_empty()
    } else {
        json_body.is_some()
    };
    let body_is_object = json_body.as_ref().is_some_and(Value::is_object);
    VerificationError::status(status, code, body_codes, decodable, body_is_object)
}

/// The bare AWS error code. Header and body may each carry a namespace
/// prefix (`com.amazonaws.bedrock#`) and a `:`-separated suffix.
fn aws_error_code(raw: &str) -> Option<String> {
    let code = raw.split_once(':').map_or(raw, |(code, _)| code);
    let code = code.rsplit_once('#').map_or(code, |(_, code)| code).trim();
    (!code.is_empty()).then(|| code.to_owned())
}

fn error_body_codes_from_json(value: &Value) -> Vec<String> {
    let Some(object) = value.as_object() else {
        return Vec::new();
    };
    ["Code", "code", "__type"]
        .into_iter()
        .filter_map(|key| object.get(key).and_then(Value::as_str))
        .filter_map(aws_error_code)
        .collect()
}

fn unknown_keys<'a>(object: &'a serde_json::Map<String, Value>, known: &[&str]) -> Option<&'a str> {
    object.keys().find_map(|key| {
        if known.contains(&key.as_str()) {
            None
        } else {
            Some(key.as_str())
        }
    })
}

fn audit_trusted_access_page(value: &Value, audit: &mut BedrockAudit) {
    let Some(root) = value.as_object() else {
        add_finding(
            audit,
            "C4",
            "the trusted-access response is not an object",
            "Review the Bedrock trusted-access program enrollment for this account.",
            None,
        );
        return;
    };
    if let Some(unknown) = unknown_keys(root, &["programSummaries", "nextToken"]) {
        add_finding(
            audit,
            "C4",
            format!("unknown trusted-access response field {unknown}"),
            "Review the Bedrock trusted-access program enrollment for this account.",
            None,
        );
    }
    let Some(programs) = root.get("programSummaries").and_then(Value::as_array) else {
        add_finding(
            audit,
            "C4",
            "the trusted-access program list is missing or has an unknown shape",
            "Review the Bedrock trusted-access program enrollment for this account.",
            None,
        );
        return;
    };
    for program in programs {
        let program_id = program.get("programId").and_then(Value::as_str);
        let status = program.get("status").and_then(Value::as_str);
        match (program_id, status) {
            (Some(_id), Some("requestable" | "eligible" | "disabled" | "revoked")) => {}
            (Some(id), Some("enabled")) => add_finding(
                audit,
                "C4",
                format!("trusted-access program {id} is enabled"),
                format!("disable trusted-access program {} at the scope that enabled it; if the member status is inherited from organization enrollment, ask the Organizations administrator to disable it", shell_quote(id)),
                None,
            ),
            (Some(id), Some(value)) => add_finding(
                audit,
                "C4",
                format!("trusted-access program {id} has unknown status {value}"),
                "Confirm the current status with AWS and disable any enabled enrollment.",
                None,
            ),
            _ => add_finding(
                audit,
                "C4",
                "a trusted-access program is missing its identifier or status",
                "Review the Bedrock trusted-access program enrollment for this account.",
                None,
            ),
        }
    }
}

fn audit_default_project_page(
    value: &Value,
    audit: &mut BedrockAudit,
    allowed_retention_modes: &[&str],
    found_default: &mut bool,
    list_shape_valid: &mut bool,
) {
    let Some(root) = value.as_object() else {
        add_finding(
            audit,
            "C5",
            "the project list response is not an object",
            default_project_fix(&audit.region, allowed_retention_modes),
            None,
        );
        *list_shape_valid = false;
        return;
    };
    if let Some(unknown) = unknown_keys(root, &["projectSummaries", "nextToken"]) {
        add_finding(
            audit,
            "C5",
            format!("unknown project-list response field {unknown}"),
            default_project_fix(&audit.region, allowed_retention_modes),
            None,
        );
    }
    let Some(projects) = root.get("projectSummaries").and_then(Value::as_array) else {
        add_finding(
            audit,
            "C5",
            "the project list is missing or has an unknown shape",
            default_project_fix(&audit.region, allowed_retention_modes),
            None,
        );
        *list_shape_valid = false;
        return;
    };
    *found_default |= projects
        .iter()
        .any(|project| project.get("id").and_then(Value::as_str) == Some("default"));
}

fn audit_enforced_guardrails_page(value: &Value, audit: &mut BedrockAudit, region: &str) {
    let Some(root) = value.as_object() else {
        add_finding(
            audit,
            "C6",
            "the enforced-guardrail response is not an object",
            "Review the account's enforced guardrail configuration.",
            None,
        );
        return;
    };
    if let Some(unknown) = unknown_keys(root, &["guardrailsConfig", "nextToken"]) {
        add_finding(
            audit,
            "C6",
            format!("unknown enforced-guardrail response field {unknown}"),
            "Review the account's enforced guardrail configuration.",
            None,
        );
    }
    let Some(guardrails) = root.get("guardrailsConfig").and_then(Value::as_array) else {
        add_finding(
            audit,
            "C6",
            "the enforced-guardrail list is missing or has an unknown shape",
            "Review the account's enforced guardrail configuration.",
            None,
        );
        return;
    };
    for guardrail in guardrails {
        let config_id = guardrail.get("configId").and_then(Value::as_str);
        let fix = config_id.map_or_else(
            || "Review the account's enforced guardrail configuration.".to_owned(),
            |id| format!("aws bedrock delete-enforced-guardrail-configuration --config-id {} --region {region}", shell_quote(id)),
        );
        add_finding(
            audit,
            "C6",
            "an enforced guardrail configuration is present",
            &fix,
            None,
        );
    }
}

fn add_finding(
    audit: &mut BedrockAudit,
    check: &'static str,
    message: impl Into<String>,
    fix: impl Into<String>,
    selector: Option<String>,
) {
    audit.findings.push(BedrockFinding {
        check,
        message: message.into(),
        fix: fix.into(),
        selector,
    });
}

fn record_error(
    audit: &mut BedrockAudit,
    check: &'static str,
    error: VerificationError,
    fix: impl Into<String>,
) {
    let kind = classify(&error);
    let fix = fix.into();
    let message = match error {
        VerificationError::HttpStatus {
            status,
            code,
            body_codes,
            ..
        } if is_permission_denial(status, code.as_deref(), &body_codes) => {
            format!(
                "AWS denied the read with HTTP {status}{}",
                code.as_deref()
                    .map_or_else(String::new, |code| format!(" ({code})"))
            )
        }
        error => error.to_string(),
    };
    match kind {
        VerificationFailureKind::Transient => audit
            .transient_errors
            .push(BedrockTransient { check, message }),
        VerificationFailureKind::Definitive => add_finding(audit, check, message, fix, None),
    }
}

fn record_pagination_stop(
    audit: &mut BedrockAudit,
    check: &'static str,
    stop: PaginationStop,
    fix: impl Into<String>,
) {
    let fix = fix.into();
    match stop {
        PaginationStop::Complete | PaginationStop::Finding => {}
        PaginationStop::InvalidToken => add_finding(
            audit,
            check,
            format!("{check} pagination token has an unknown value"),
            fix,
            None,
        ),
        PaginationStop::RepeatedToken => add_finding(
            audit,
            check,
            format!("{check} pagination repeated a token"),
            fix,
            None,
        ),
        PaginationStop::PageLimit => add_finding(
            audit,
            check,
            format!("{check} pagination exceeded {MAX_PAGES} pages"),
            "Retry after confirming the AWS response shape.",
            None,
        ),
        PaginationStop::Request(error) => record_error(audit, check, error, fix),
    }
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn query_escape(value: &str) -> String {
    value
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

fn logging_fix(region: &str) -> String {
    format!("aws bedrock delete-model-invocation-logging-configuration --region {region}")
}

fn account_suffix(account_id: &str) -> String {
    account_id
        .get(account_id.len().saturating_sub(4)..)
        .map_or_else(|| "????".to_owned(), |suffix| format!("...{suffix}"))
}

/// Whether a sorted, unique set of supported account retention modes is valid.
#[must_use]
pub fn valid_retention_modes<T: AsRef<str>>(modes: &[T]) -> bool {
    !modes.is_empty()
        && modes.len() <= 3
        && modes
            .iter()
            .all(|mode| matches!(mode.as_ref(), "aws_review" | "default" | "none"))
        && modes
            .windows(2)
            .all(|pair| pair[0].as_ref() < pair[1].as_ref())
}

fn retention_modes_label(modes: &[&str]) -> String {
    if modes.is_empty() {
        "no shared mode".to_owned()
    } else {
        modes.join(", ")
    }
}

fn retention_modes_fix(region: &str, modes: &[&str]) -> String {
    if !valid_retention_modes(modes) {
        return format!(
            "Update the Runtime bindings verified in {region} so their retention_modes have a non-empty intersection of supported modes (`aws_review`, `default`, and/or `none`)."
        );
    }
    format!(
        "aws bedrock put-account-data-retention --mode {} --region {region} (allowed mode(s): {})",
        modes[0],
        retention_modes_label(modes)
    )
}

fn default_project_fix(region: &str, modes: &[&str]) -> String {
    if !valid_retention_modes(modes) {
        return format!(
            "Update the Runtime bindings verified in {region} so their retention_modes have a non-empty intersection of supported modes (`aws_review`, `default`, and/or `none`). The default project cannot be updated directly; if this finding persists, contact AWS Support about its data retention."
        );
    }
    let command = retention_modes_fix(region, modes);
    format!(
        "Keep the account data-retention mode within the allowed mode(s) {} using `{command}`. The default project cannot be updated directly; if this finding persists, contact AWS Support about its data retention.",
        retention_modes_label(modes)
    )
}

#[cfg(test)]
mod tests;
