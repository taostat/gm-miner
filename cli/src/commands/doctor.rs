//! `gmcli doctor` — a preflight checklist run before deploying.

use std::{collections::BTreeSet, future::Future};

use anyhow::{bail, Result};

use gm_azure_verify::{
    AzureAudit, AzureDeployment, AzureProvider, AzureVerifier, AzureVerifyConfig,
};
use gm_bedrock_verify::{
    classify_verification_error, runtime_verification_inputs, BedrockApiFormat, BedrockAudit,
    BedrockBindingEndpoint, BedrockBindingV2, BedrockCredentials, BedrockFinding,
    BedrockHistoryAudit, BedrockHistoryAuditReport, BedrockTransient, BedrockVerifier,
    RegionVerificationInputs, VerificationFailureKind,
};
mod cloud_probe;
use cloud_probe::cloud_identity_check;
#[cfg(test)]
use cloud_probe::{cloud_probe_body, cloud_probe_url};
use gm_miner_cli::{
    bedrock_bindings::fetch_runtime_bindings,
    client::{build_http_client, RegistryClient, PAYOUT_ADDRESS_CAPABILITY},
    config::{Config, ProviderKeys},
    network::Network,
    notifications::escape_controls,
    types::{MinerStatus, PayoutAddressStatus},
};

use crate::commands::persist::try_refresh_token;

/// The state of one `doctor` checklist line.
#[derive(Debug, PartialEq, Eq)]
enum Status {
    /// Ready — nothing to do.
    Pass,
    /// A normal pre-deploy state worth surfacing but not a failure (e.g. the
    /// hotkey isn't registered yet — the first `deploy` registers it).
    Info,
    /// An optional setting is absent or not supported by this registry.
    Warn,
    /// Needs the operator's attention before deploying.
    Fail,
}

/// One line of the `doctor` checklist: a status mark, a label, and an
/// optional note (the resolved detail for a pass, the actionable fix for a
/// fail, or context for an info line).
struct Check {
    status: Status,
    label: String,
    note: String,
}

impl Check {
    fn pass(label: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status: Status::Pass,
            label: label.into(),
            note: detail.into(),
        }
    }

    fn info(label: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status: Status::Info,
            label: label.into(),
            note: detail.into(),
        }
    }

    fn warn(label: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status: Status::Warn,
            label: label.into(),
            note: detail.into(),
        }
    }

    fn fail(label: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            status: Status::Fail,
            label: label.into(),
            note: fix.into(),
        }
    }

    fn is_failure(&self) -> bool {
        self.status == Status::Fail
    }

    fn render(&self) {
        print!("{}", self.render_text());
    }

    fn render_text(&self) -> String {
        let (mark, note_prefix) = match self.status {
            Status::Pass => ("[ok]", "      "),
            Status::Info => ("[--]", "      "),
            Status::Warn => ("[warn]", "      → "),
            Status::Fail => ("[!!]", "      → "),
        };
        let mut lines = vec![format!("  {mark} {}", self.label)];
        if self.note.is_empty() {
            return format!("{}\n", lines.join("\n"));
        }
        // A note can run to several lines (the Azure check lists one finding —
        // and the `az` command that clears it — per capture surface it found).
        // Only the first line carries the mark's prefix; the rest align under it.
        for (i, line) in self.note.lines().enumerate() {
            if i == 0 {
                lines.push(format!("{note_prefix}{line}"));
            } else {
                lines.push(format!("        {line}"));
            }
        }
        format!("{}\n", lines.join("\n"))
    }
}

/// `gmcli doctor` — a preflight checklist run before deploying.
///
/// Each check renders green/red with an actionable fix. The hotkey-
/// registration check probes `GET /miners/me`; a 401/403/404 renders as
/// "not registered on subnet N" rather than a raw body, and its remedy names
/// `register-hotkey`.
pub(crate) async fn cmd_doctor(cfg: Config) -> Result<()> {
    let network = cfg.resolved_network();
    println!(
        "gmcli doctor — preflight for {network} (netuid {})\n",
        network.netuid()
    );

    // Non-interactively refresh an expired-but-refreshable token up front so
    // the checklist reflects what a real deploy would see. Unlike the deploy
    // path's `ensure_fresh_token`, this never falls back to an interactive
    // device-code login — a preflight diagnostic must not open a browser or
    // block on auth. A refresh that can't happen leaves the config as-is and
    // `login_check`/`hotkey_check` report the true state.
    let cfg = try_refresh_token(cfg).await;

    let provider_keys = provider_keys_check(&cfg);
    let mut checks = vec![
        network_check(network, &cfg),
        login_check(&cfg),
        provider_keys,
        phala_cli_check(),
        phala_api_key_check(&cfg),
    ];
    checks.extend(azure_checks(cfg.provider_keys.as_ref()).await);
    checks
        .extend(bedrock_checks(cfg.provider_keys.as_ref(), network, fetch_runtime_bindings).await);
    checks.extend(unqualified_checks(cfg.provider_keys.as_ref()));
    checks.push(hotkey_check(cfg.clone()).await);
    checks.push(payout_address_check(cfg).await);

    for check in &checks {
        check.render();
    }

    let failures = checks.iter().filter(|c| c.is_failure()).count();
    println!();
    if failures == 0 {
        println!(
            "No blocking failures — review any informational checks above before `gmcli deploy`."
        );
        Ok(())
    } else {
        bail!("{failures} check(s) need attention before deploying (see above).");
    }
}

fn network_check(network: Network, cfg: &Config) -> Check {
    Check::pass(
        format!("Network: {network} (netuid {})", network.netuid()),
        format!("registry {} · chain {}", cfg.api_url(), network.chain_ws()),
    )
}

fn login_check(cfg: &Config) -> Check {
    match cfg.active_tokens() {
        Some(t) if t.access_token.is_some() && !t.is_expired_or_near() => {
            Check::pass("Logged in (token valid)", String::new())
        }
        // An expired access token with a stored refresh token is not a
        // failure: the next registry call refreshes it silently
        // (`ensure_fresh_token`), so the operator does not need to log in
        // again.
        Some(t) if t.access_token.is_some() && t.refresh_token.is_some() => {
            Check::pass("Logged in (token refreshes on next use)", String::new())
        }
        Some(t) if t.access_token.is_some() => {
            Check::fail("Logged in", "your session has expired — run `gmcli login`")
        }
        _ => Check::fail("Logged in", "not logged in — run `gmcli login`"),
    }
}

fn provider_keys_check(cfg: &Config) -> Check {
    let Some(keys) = cfg.provider_keys.as_ref() else {
        return Check::fail(
            "Provider keys usable",
            "no usable provider keys — run `gmcli set-api-keys --anthropic <key>` (and/or --openai / --google / --chutes / --zai / --moonshot / --deepinfra / --kubetee / --engy / --moonmath, or configure Bedrock/Azure upstreams)",
        );
    };
    if !keys.any_set() {
        return Check::fail(
            "Provider keys usable",
            "no usable provider keys — selected cloud upstreams need their selector and required key, or configure a direct provider key",
        );
    }
    if let Err(err) = keys.validate_upstreams() {
        return Check::fail("Provider upstream config", err.to_string());
    }
    Check::pass("Provider keys usable", "upstream config valid")
}

/// Every Azure account the configured upstream selectors put in the request
/// path, with the ARM coordinates to read its control plane.
///
/// A target is only built when the selector is Azure-backed *and* every ARM
/// field is present: an incomplete one is `provider_keys_check`'s failure to
/// report (it names the missing flag), and there is nothing to verify until it
/// is fixed.
fn azure_targets(keys: &ProviderKeys) -> Vec<AzureVerifyConfig> {
    let mut targets = Vec::new();
    if keys.anthropic_upstream.as_deref() == Some("foundry") {
        targets.extend(azure_target(
            AzureProvider::Foundry,
            keys.azure_foundry_endpoint.as_deref(),
            [
                keys.azure_foundry_tenant_id.as_deref(),
                keys.azure_foundry_subscription_id.as_deref(),
                keys.azure_foundry_resource_group.as_deref(),
                keys.azure_foundry_client_id.as_deref(),
                keys.azure_foundry_client_secret.as_deref(),
            ],
        ));
    }
    if keys.openai_upstream.as_deref() == Some("azure") {
        targets.extend(azure_target(
            AzureProvider::OpenAi,
            keys.azure_openai_endpoint.as_deref(),
            [
                keys.azure_tenant_id.as_deref(),
                keys.azure_subscription_id.as_deref(),
                keys.azure_resource_group.as_deref(),
                keys.azure_client_id.as_deref(),
                keys.azure_client_secret.as_deref(),
            ],
        ));
    }
    targets
}

/// The ARM service-principal coordinates, in the order `AzureVerifyConfig`
/// names them: tenant, subscription, resource group, client id, client secret.
///
/// Every value is passed to the verifier **verbatim** — exactly the bytes
/// `render_env_file` will write into the CVM's env (`value.unwrap_or("")`, no
/// normalization). Trimming them here would be its own drift: a secret stored
/// with a stray space would pass doctor and then be rejected by Entra inside the
/// enclave, which is the precise failure this check exists to prevent.
fn azure_target(
    provider: AzureProvider,
    endpoint: Option<&str>,
    arm: [Option<&str>; 5],
) -> Option<AzureVerifyConfig> {
    let [tenant_id, subscription_id, resource_group, client_id, client_secret] = arm;
    Some(AzureVerifyConfig {
        provider,
        endpoint: configured(endpoint)?,
        tenant_id: configured(tenant_id)?,
        subscription_id: configured(subscription_id)?,
        resource_group: configured(resource_group)?,
        client_id: configured(client_id)?,
        client_secret: configured(client_secret)?,
    })
}

/// A field counts as configured when it holds something other than whitespace —
/// the same test `ProviderKeys::validate_upstreams` applies, so a half-set
/// target is reported there and not audited here. The value itself is returned
/// unchanged.
fn configured(value: Option<&str>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty()).map(str::to_owned)
}

/// Run the owner-capture sweep `attestd` runs at boot, here, before the
/// operator pays for a CVM that would crashloop on it.
///
/// This is the same code the enclave's fail-closed boot gate runs
/// (`gm-azure-verify`), not a re-implementation of it — a `[ok]` here is a
/// promise the boot gate keeps. With no Azure-backed upstream selected there is
/// nothing to check and no line is printed.
async fn azure_checks(keys: Option<&ProviderKeys>) -> Vec<Check> {
    let targets = keys.map(azure_targets).unwrap_or_default();
    if targets.is_empty() {
        return Vec::new();
    }
    let verifier = match AzureVerifier::new() {
        Ok(verifier) => verifier,
        Err(err) => {
            return vec![Check::fail(
                "Azure owner-capture preflight",
                format!("couldn't build an HTTPS client to reach Azure: {err:#}"),
            )]
        }
    };
    let client = match build_http_client() {
        Ok(client) => client,
        Err(error) => return vec![Check::fail("Cloud model echo preflight", error.to_string())],
    };
    let valid_keys = keys.filter(|keys| keys.validate_upstreams().is_ok());
    let mut checks = Vec::new();
    for target in &targets {
        let api_key = valid_keys.and_then(|keys| match target.provider {
            AzureProvider::OpenAi => keys.azure_openai_api_key.as_deref(),
            AzureProvider::Foundry => keys.azure_foundry_api_key.as_deref(),
        });
        checks.extend(azure_check(&verifier, target, &client, api_key).await);
    }
    checks
}

/// Runtime credentials enable the v2 binding read, account audit and probes.
async fn bedrock_checks(
    keys: Option<&ProviderKeys>,
    network: Network,
    fetch: impl AsyncFnOnce(Network) -> Result<Vec<BedrockBindingV2>>,
) -> Vec<Check> {
    let Some(keys) = keys else { return Vec::new() };
    let messages_enabled = keys.anthropic_upstream.as_deref() == Some("bedrock");
    let credentials = match keys.bedrock_runtime_credentials() {
        Ok(None) => return Vec::new(),
        Ok(Some((id, secret))) => BedrockCredentials::new(id, secret),
        Err(error) => {
            return vec![Check::fail(
                "Bedrock runtime credentials",
                error.to_string(),
            )]
        }
    };
    let bindings = match fetch(network).await {
        Ok(bindings) => bindings,
        Err(error) => {
            return vec![Check::fail(
                "Bedrock registry bindings",
                format!(
                    "couldn't read the fixed {network} registry v2 bindings over verified HTTPS: {error:#}"
                ),
            )]
        }
    };
    let inputs = match runtime_verification_inputs(bindings.iter()) {
        Ok(inputs) => inputs,
        Err(error) => return vec![Check::fail("Bedrock registry bindings", error)],
    };
    if inputs.is_empty() {
        return vec![Check::info(
            "Bedrock Runtime registry bindings",
            format!("the fixed {network} registry v2 has no Runtime bindings; no account regions were checked"),
        )];
    }

    let verifier = match BedrockVerifier::new() {
        Ok(verifier) => verifier,
        Err(error) => {
            return vec![Check::fail(
                "Bedrock runtime account",
                format!("couldn't create the HTTPS verification client: {error:#}"),
            )]
        }
    };
    let mut checks = Vec::new();
    let mut verified = BTreeSet::new();
    for (region, input) in &inputs {
        if audit_bedrock_region(&verifier, &credentials, region, input, &mut checks).await {
            verified.insert(region.clone());
        }
    }
    checks.extend(
        bedrock_probes(
            &bindings,
            &verified,
            messages_enabled,
            |region| async {
                let input = inputs
                    .get(region)
                    .ok_or_else(|| anyhow::anyhow!("unknown region"))?;
                verifier
                    .verify_capture_settings_with_retention_modes(
                        &credentials,
                        region,
                        &input.retention_mode_refs(),
                        &|| {},
                    )
                    .await
            },
            |binding, kind| kind.send(&verifier, &credentials, binding),
        )
        .await,
    );
    checks
}

async fn audit_bedrock_region(
    verifier: &BedrockVerifier,
    credentials: &BedrockCredentials,
    region: &str,
    input: &RegionVerificationInputs,
    checks: &mut Vec<Check>,
) -> bool {
    let allowed_modes = input.retention_mode_refs();
    let audit = match verifier
        .audit_region_with_binding_inputs(credentials, region, input)
        .await
    {
        Ok(audit) => audit,
        Err(error) => {
            checks.push(Check::fail(
                format!("Bedrock runtime {region}"),
                format!("couldn't run the Bedrock verification: {error:#}; check the two Bedrock runtime credential flags"),
            ));
            return false;
        }
    };
    let histories = verifier
        .audit_history(
            credentials,
            std::slice::from_ref(&audit.region),
            &allowed_modes,
        )
        .await;
    record_bedrock_audit(&audit, &input.retention_modes, histories, checks)
}

fn record_bedrock_audit(
    audit: &BedrockAudit,
    allowed_modes: &[String],
    histories: Result<BedrockHistoryAuditReport>,
    checks: &mut Vec<Check>,
) -> bool {
    let region = &audit.region;
    checks.extend(bedrock_audit_checks(audit, allowed_modes));
    match histories {
        Ok(report) => {
            checks.extend(bedrock_history_checks(&report));
            audit.passed()
                && matches!(report.audits.as_slice(), [history] if history.region == *region && history.passed())
        }
        Err(error) => {
            checks.push(Check::fail(
                format!("Bedrock change history {region}"),
                format!(
                    "couldn't check the account's change history for capture-setting changes: {error:#}\nfix: grant cloudtrail:LookupEvents to the verification IAM user"
                ),
            ));
            false
        }
    }
}

async fn bedrock_probes<'a, F, Fut, R, Checked>(
    bindings: &'a [BedrockBindingV2],
    verified_regions: &BTreeSet<String>,
    messages_enabled: bool,
    mut recheck: R,
    mut probe: F,
) -> Vec<Check>
where
    R: FnMut(&'a str) -> Checked,
    Checked: Future<Output = Result<()>>,
    F: FnMut(&'a BedrockBindingV2, RuntimeProbe) -> Fut,
    Fut: Future<Output = Result<String>>,
{
    let mut checks = Vec::new();
    'bindings: for binding in bindings {
        let Some(kind) = probe_kind(binding, messages_enabled) else {
            continue;
        };
        if !binding
            .verify_regions
            .iter()
            .all(|region| verified_regions.contains(region))
        {
            continue;
        }
        // Earlier regional audits and probes can take minutes. Reconfirm the
        // account settings for this row immediately before incurring a charge.
        for region in &binding.verify_regions {
            if recheck(region).await.is_err() {
                checks.push(Check::fail(
                    format!("Bedrock binding {}/{}", kind.provider(), binding.model),
                    format!("could not reconfirm account settings in {region}; probe skipped"),
                ));
                continue 'bindings;
            }
        }
        checks.push(bedrock_model_probe_check(
            binding,
            kind,
            &binding.region,
            probe(binding, kind).await,
        ));
    }
    checks
}

fn bedrock_audit_checks(audit: &BedrockAudit, allowed_modes: &[String]) -> Vec<Check> {
    let mut checks = Vec::new();
    let c0_finding = audit.findings.iter().find(|finding| finding.check == "C0");
    let c0_transient = audit
        .transient_errors
        .iter()
        .find(|error| error.check == "C0");
    match (c0_finding, c0_transient, audit.account_id.as_deref(), audit.principal_arn.as_deref()) {
        (Some(finding), _, _, _) => checks.push(bedrock_finding_check("Bedrock runtime account", finding)),
        (None, Some(error), _, _) => checks.push(bedrock_transient_check("Bedrock runtime account", error)),
        (None, None, Some(account_id), Some(principal_arn)) => checks.push(Check::pass(
            "Bedrock runtime account",
            format!("account ...{}, {}", account_id_suffix(account_id), principal_label(principal_arn)),
        )),
        _ => checks.push(Check::fail(
            "Bedrock runtime account",
            "AWS did not return an account identity; check that the IAM user access key is active and belongs to the intended account",
        )),
    }

    let regional_findings = audit
        .findings
        .iter()
        .filter(|finding| finding.check != "C0" && finding.check != "C8")
        .collect::<Vec<_>>();
    let regional_transients = audit
        .transient_errors
        .iter()
        .filter(|error| error.check != "C0" && error.check != "C8")
        .collect::<Vec<_>>();
    if regional_findings.is_empty() && regional_transients.is_empty() {
        checks.push(Check::pass(
            format!("Bedrock runtime {}", audit.region),
            format!(
                "invocation logging off; account retention mode within the registry-allowed set ({}); no retention storage; no trusted access program enabled; no enforced guardrail (account, organization)",
                allowed_modes.join(", ")
            ),
        ));
    } else {
        let mut notes = Vec::new();
        for finding in regional_findings {
            notes.push(format!(
                "{}: {}\nfix: {}",
                finding.check, finding.message, finding.fix
            ));
        }
        for error in regional_transients {
            notes.push(format!(
                "{} could not be verified: {}; retry when AWS is available and check the IAM read policy",
                error.check, error.message
            ));
        }
        checks.push(Check::fail(
            format!("Bedrock runtime {}", audit.region),
            notes.join("\n"),
        ));
    }

    let c8_findings = audit
        .findings
        .iter()
        .filter(|finding| finding.check == "C8")
        .collect::<Vec<_>>();
    let c8_transients = audit
        .transient_errors
        .iter()
        .filter(|error| error.check == "C8")
        .collect::<Vec<_>>();
    if c8_findings.is_empty() && c8_transients.is_empty() {
        checks.push(Check::info(
            format!("Bedrock Runtime profiles {}", audit.region),
            if audit.passed() {
                format!(
                    "registry-selected inference profiles in {} are active; inference probes follow the account checks",
                    audit.region
                )
            } else {
                format!(
                    "registry-selected inference profiles in {} are active; inference probes are skipped until the account checks pass",
                    audit.region
                )
            },
        ));
    } else {
        for finding in c8_findings {
            let label = finding.selector.as_deref().map_or_else(
                || format!("Bedrock Runtime profiles {}", audit.region),
                |selector| format!("Bedrock Runtime profile {selector}"),
            );
            checks.push(bedrock_finding_check(&label, finding));
        }
        for error in c8_transients {
            checks.push(bedrock_transient_check(
                &format!("Bedrock Runtime profiles {}", audit.region),
                error,
            ));
        }
    }
    checks
}

fn bedrock_history_checks(report: &BedrockHistoryAuditReport) -> Vec<Check> {
    let mut checks = report
        .audits
        .iter()
        .map(bedrock_regional_history_check)
        .collect::<Vec<_>>();
    let mut organization_notes = report
        .informational
        .iter()
        .filter(|note| note.starts_with("C7 "))
        .cloned()
        .collect::<Vec<_>>();
    for event in &report.organization_events {
        organization_notes.push(format!(
            "not a complete record: {} at {} in {} by {}",
            event.event_name,
            event.timestamp_text(),
            event.region,
            event.caller_arn
        ));
    }
    checks.push(Check::info(
        "Bedrock C7 Organizations history",
        organization_notes.join("\n"),
    ));
    for note in report
        .informational
        .iter()
        .filter(|note| !note.starts_with("C7 "))
    {
        let label = if note.starts_with("CloudTrail history range requested:") {
            "Bedrock CloudTrail history range"
        } else {
            "Bedrock CloudTrail history information"
        };
        checks.push(Check::info(label, note.clone()));
    }
    checks.push(Check::info(
        "Bedrock CloudTrail lookups",
        format!(
            "{} LookupEvents requests in this audit",
            report.lookup_count
        ),
    ));
    checks
}

fn bedrock_regional_history_check(audit: &BedrockHistoryAudit) -> Check {
    let label = format!("Bedrock change history {}", audit.region);
    let mut notes = vec!["checks regional capture-setting history".to_owned()];
    for finding in &audit.findings {
        notes.push(format!(
            "{} at {} in {} by {}",
            finding.event_name,
            finding.timestamp_text(),
            finding.region,
            finding.caller_arn,
        ));
    }
    if let Some(clear_at) = audit.findings_clear_at() {
        notes.push(format!(
            "fix: Runtime serving in {} stays closed until {}. Serve from an AWS account with no \
             such change in the last {} days, or wait until then.",
            audit.region,
            clear_at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
            gm_bedrock_verify::CLOUDTRAIL_HISTORY_LOOKBACK.as_secs() / 86_400,
        ));
    }
    for event in &audit.informational {
        notes.push(format!(
            "informational: {} at {} in {} by {}",
            event.event_name,
            event.timestamp_text(),
            event.region,
            event.caller_arn
        ));
    }
    for error in &audit.read_errors {
        notes.push(format!("{}\nfix: {}", error.message, error.fix));
    }
    let detail = if audit.findings.is_empty()
        && audit.read_errors.is_empty()
        && audit.informational.is_empty()
    {
        format!("{}; no capture-setting changes found", notes[0])
    } else {
        notes.join("\n")
    };
    if audit.passed() {
        Check::pass(label, detail)
    } else {
        Check::fail(label, detail)
    }
}

fn bedrock_model_probe_check(
    binding: &BedrockBindingV2,
    probe_kind: RuntimeProbe,
    region: &str,
    result: anyhow::Result<String>,
) -> Check {
    let label = format!(
        "Bedrock binding {}/{}",
        probe_kind.provider(),
        binding.model
    );
    match result {
        Ok(model) if model == binding.response_model => Check::pass(
            label,
            format!(
                "{} from {region}; system-defined profile verified; echoed {}; expected response_model {}",
                binding.upstream_model.escape_debug(),
                model.escape_debug(),
                binding.response_model.escape_debug()
            ),
        ),
        Ok(model) => Check::fail(
            label,
            format!(
                "one-token {} probe for {} echoed {}; expected response_model {}; fix: check the selected profile and its raw response model",
                probe_kind.label(),
                binding.upstream_model.escape_debug(),
                model.escape_debug(),
                binding.response_model.escape_debug()
            ),
        ),
        Err(error) => {
            let advice = match classify_verification_error(&error) {
                VerificationFailureKind::Transient => {
                    "retry when AWS is available and inspect the request's AWS Region"
                }
                VerificationFailureKind::Definitive => {
                    "check bedrock:InvokeModel permission, profile availability, and request shape"
                }
            };
            Check::fail(
                label,
                format!(
                    "one-token {} probe could not be verified: {error}; fix: {advice}",
                    probe_kind.label()
                ),
            )
        }
    }
}

#[derive(Clone, Copy)]
enum RuntimeProbe {
    AmazonChat,
    AnthropicMessages,
}

impl RuntimeProbe {
    async fn send(
        self,
        verifier: &BedrockVerifier,
        credentials: &BedrockCredentials,
        binding: &BedrockBindingV2,
    ) -> Result<String> {
        let region = &binding.region;
        let selector = &binding.upstream_model;
        match self {
            Self::AnthropicMessages => {
                verifier
                    .anthropic_messages_model_echo(credentials, region, selector)
                    .await
            }
            Self::AmazonChat => {
                verifier
                    .chat_completion_model_echo(credentials, region, selector)
                    .await
            }
        }
    }

    const fn provider(self) -> &'static str {
        match self {
            Self::AmazonChat => "amazon",
            Self::AnthropicMessages => "anthropic",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::AmazonChat => "Chat Completions",
            Self::AnthropicMessages => "Anthropic Messages",
        }
    }
}

fn probe_kind(binding: &BedrockBindingV2, messages_enabled: bool) -> Option<RuntimeProbe> {
    match (
        binding.endpoint,
        binding.provider.as_str(),
        binding.api_format,
    ) {
        (BedrockBindingEndpoint::Runtime, "amazon", BedrockApiFormat::OpenAiChat) => {
            Some(RuntimeProbe::AmazonChat)
        }
        (BedrockBindingEndpoint::Runtime, "anthropic", BedrockApiFormat::AnthropicMessages)
            if messages_enabled =>
        {
            Some(RuntimeProbe::AnthropicMessages)
        }
        _ => None,
    }
}

fn bedrock_finding_check(label: &str, finding: &BedrockFinding) -> Check {
    Check::fail(
        label,
        format!(
            "{}: {}\nfix: {}",
            finding.check, finding.message, finding.fix
        ),
    )
}

fn bedrock_transient_check(label: &str, error: &BedrockTransient) -> Check {
    Check::fail(
        label,
        format!(
            "{} could not be verified: {}; retry when AWS is available and check the IAM read policy",
            error.check, error.message
        ),
    )
}

fn account_id_suffix(account_id: &str) -> &str {
    account_id
        .get(account_id.len().saturating_sub(4)..)
        .unwrap_or("????")
}

fn principal_label(principal_arn: &str) -> String {
    if let Some(user) = principal_arn.split(":user/").nth(1) {
        return format!("user {}", user.rsplit('/').next().unwrap_or(user));
    }
    format!(
        "principal {}",
        principal_arn.rsplit('/').next().unwrap_or("unknown")
    )
}

fn unqualified_checks(keys: Option<&ProviderKeys>) -> Vec<Check> {
    let Some(keys) = keys else { return Vec::new() };
    let mut checks = Vec::new();
    if keys.openai_upstream.as_deref() == Some("azure") {
        checks.push(Check::info(
            "Azure OpenAI Responses",
            "skipped: surface is unqualified; a successful chat echo only identifies the deployment name",
        ));
    }
    if keys.anthropic_upstream.as_deref() == Some("bedrock") && keys.bedrock_api_key.is_some() {
        checks.push(Check::info(
            "Bedrock Mantle inference",
            "skipped: doctor does not send Mantle model requests; registry admission verifies the raw Mantle model identity",
        ));
    }
    checks
}

fn deployment_inventory(deployments: &[AzureDeployment], provider: AzureProvider) -> Check {
    let rows = deployments
        .iter()
        .map(|deployment| {
            let binding = match deployment.verify_binding(provider) {
                Ok(true) => "verified".to_owned(),
                Ok(false) => "non-catalog".to_owned(),
                Err(error) => format!("INVALID: {}", error.to_string().escape_debug()),
            };
            vec![
                deployment.name.escape_debug().to_string(),
                deployment
                    .format
                    .as_deref()
                    .unwrap_or("<missing>")
                    .escape_debug()
                    .to_string(),
                deployment
                    .model
                    .as_deref()
                    .unwrap_or("<missing>")
                    .escape_debug()
                    .to_string(),
                deployment
                    .version
                    .as_deref()
                    .unwrap_or("<missing>")
                    .escape_debug()
                    .to_string(),
                binding,
            ]
        })
        .collect::<Vec<_>>();
    Check::info(
        format!("ARM deployments ({})", provider.label()),
        gm_miner_cli::table::render(&["NAME", "FORMAT", "MODEL", "VERSION", "BINDING"], &rows)
            .join("\n"),
    )
}

/// Blank every GUID out of a message before printing it.
///
/// A failed ARM/Entra call carries the URL it was made to and the body Azure
/// answered with — which between them name the tenant, the subscription, the
/// client id, and Azure's own correlation ids. Doctor output is the first thing
/// an operator pastes into an issue or a support channel, so the ids come out.
/// Nothing actionable is lost: the status code, the `AADSTS…` code, and the
/// resource names all survive.
///
/// The `az` commands in a *finding* are left alone on purpose — they carry the
/// operator's own subscription id because they have to run.
fn redact_ids(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(found) = next_guid(rest) {
        out.push_str(&rest[..found]);
        out.push_str("<redacted>");
        rest = &rest[found + GUID_LEN..];
    }
    out.push_str(rest);
    out
}

/// `8-4-4-4-12` hex, the shape of every Azure tenant/subscription/client id.
const GUID_LEN: usize = 36;
const GUID_GROUPS: [usize; 5] = [8, 4, 4, 4, 12];

/// The byte offset of the first GUID in `text`, if any.
fn next_guid(text: &str) -> Option<usize> {
    (0..text.len())
        .filter(|start| text.is_char_boundary(*start))
        .find(|start| text.get(*start..start + GUID_LEN).is_some_and(is_guid))
}

fn is_guid(candidate: &str) -> bool {
    let mut rest = candidate;
    for (i, group) in GUID_GROUPS.iter().enumerate() {
        let Some(chunk) = rest.get(..*group) else {
            return false;
        };
        if !chunk.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        rest = &rest[*group..];
        if i < GUID_GROUPS.len() - 1 {
            if rest.as_bytes().first() != Some(&b'-') {
                return false;
            }
            rest = &rest[1..];
        }
    }
    rest.is_empty()
}

async fn azure_check(
    verifier: &AzureVerifier,
    target: &AzureVerifyConfig,
    client: &reqwest::Client,
    api_key: Option<&str>,
) -> Vec<Check> {
    let audit = match verifier.audit_target(target).await {
        Ok(audit) => audit,
        Err(error) => return vec![Check::fail(
            format!("Azure account verification ({})", target.provider.label()),
            format!("couldn't verify {} with Azure: {}\ncheck the ARM service principal from `gmcli set-api-keys` (tenant/subscription/resource-group/client-id/secret)", target.endpoint, redact_ids(&format!("{error:#}"))),
        )],
    };
    let mut checks = vec![
        azure_audit_check(&audit),
        azure_change_history_check(&audit),
        deployment_inventory(&audit.deployments, target.provider),
    ];
    if let Some(api_key) = api_key {
        checks.extend(cloud_deployment_checks(client, target, api_key, &audit.deployments).await);
    }
    checks
}

async fn cloud_deployment_checks(
    client: &reqwest::Client,
    target: &AzureVerifyConfig,
    api_key: &str,
    deployments: &[AzureDeployment],
) -> Vec<Check> {
    let mut checks = Vec::new();
    for deployment in deployments {
        if matches!(deployment.verify_binding(target.provider), Ok(true)) {
            checks.push(
                cloud_identity_check(
                    client,
                    target.provider,
                    &target.endpoint,
                    api_key,
                    &deployment.name,
                )
                .await,
            );
        }
    }
    checks
}

fn azure_audit_check(audit: &AzureAudit) -> Check {
    let label = format!("Azure account verification ({})", audit.provider.label());
    if audit.passed() {
        return Check::pass(
            label,
            format!(
                "{} · account and {} project(s) clean; catalog-named deployment bindings verified; change history clean",
                audit.host, audit.projects_swept,
            ),
        );
    }
    Check::fail(
        label,
        format!(
        "{} would fail `attestd`'s boot gate — the CVM will crashloop until this is cleared:\n{}",
        audit.host, audit.findings.join("\n"),
    ),
    )
}

fn azure_change_history_check(audit: &AzureAudit) -> Check {
    let label = format!("Azure change history ({})", audit.provider.label());
    if !audit.change_history_read {
        return Check::info(label, "Activity Log read did not complete");
    }
    if audit.change_history.is_empty() {
        return Check::pass(
            label,
            "no capture-setting changes recorded in the last 90 days",
        );
    }
    let mut records = audit.change_history.iter().collect::<Vec<_>>();
    records.sort_by(|left, right| {
        right
            .event_timestamp
            .get(..19)
            .cmp(&left.event_timestamp.get(..19))
    });
    let mut lines = records
        .iter()
        .take(10)
        .map(|record| {
            let resource_leaf = record
                .resource_id
                .rsplit('/')
                .next()
                .unwrap_or(&record.resource_id);
            format!(
                "{}  {}  {} ({})",
                record.event_timestamp, record.operation, resource_leaf, record.status
            )
        })
        .collect::<Vec<_>>();
    if records.len() > 10 {
        lines.push(format!("(+{} more)", records.len() - 10));
    }
    Check::info(label, lines.join("\n"))
}

fn phala_cli_check() -> Check {
    match gm_miner_cli::dependency::check_dependency(&gm_miner_cli::dependency::PHALA) {
        Ok(()) => Check::pass("`phala` CLI version", String::new()),
        Err(error) => Check::fail("`phala` CLI version", error.to_string()),
    }
}

fn phala_api_key_check(cfg: &Config) -> Check {
    // Accept exactly the sources `deploy` resolves a Phala credential from
    // (env var, saved gmcli config key, or an existing `phala` CLI session),
    // so doctor never reports a deploy that can authenticate as not ready.
    match gm_miner_cli::phala::credential_source(cfg.phala_api_key.as_deref()) {
        Some(source) => Check::pass(format!("Phala Cloud credential ({source})"), String::new()),
        None => Check::fail(
            "Phala Cloud API key",
            "no Phala credential — set PHALA_API_KEY, run `phala login`, \
             or paste a key when `gmcli deploy` prompts (it is then saved)",
        ),
    }
}

/// Probe `GET /miners/me` and classify the result for the doctor checklist.
///
/// A 401/403/404 means the hotkey isn't registered on the subnet — rendered
/// as an actionable line, never the raw body. The 404 remedy names
/// `register-hotkey` (and its `--hotkey-ss58` bring-your-own escape hatch).
async fn hotkey_check(cfg: Config) -> Check {
    let network = cfg.resolved_network();
    let netuid = network.netuid();
    if cfg
        .active_tokens()
        .and_then(|t| t.access_token.as_deref())
        .is_none()
    {
        return Check::fail(
            format!("Registered with gm on subnet {netuid}"),
            "can't check until you're logged in — run `gmcli login`",
        );
    }

    let mut client = RegistryClient::new(cfg.clone());
    let resp = match client.get(gm_miner_cli::client::ME_PATH).await {
        Ok(resp) => resp,
        Err(err) => {
            return Check::fail(
                format!("Registered with gm on subnet {netuid}"),
                format!("couldn't reach the registry: {err}"),
            );
        }
    };

    let label = format!("Registered with gm on subnet {netuid}");
    let status = resp.status();
    if status.is_success() {
        let hotkey = resp
            .json::<MinerStatus>()
            .await
            .map_or_else(|_| "<registered>".to_owned(), |m| m.hotkey);
        return Check::pass(label, hotkey);
    }
    // A 404 is the expected state before the first deploy: the registry has no
    // miner record for this hotkey yet. This branch is only reached once logged
    // in, so the hotkey identity is already known — the only step left is
    // `deploy`, which posts `/miners/register` and creates the record this probe
    // reads. Surface it as informational, not a failure — doctor *precedes* it.
    if status.as_u16() == 404 {
        let who = cfg
            .token_hotkey()
            .map_or_else(|| "your hotkey".to_owned(), |hk| format!("hotkey {hk}"));
        return Check::info(
            label,
            format!(
                "no registry record for {who} on `{network}` yet — your first \
                 `gmcli deploy` creates it. On the wrong network? Pass \
                 `--network mainnet`/`--network testnet`."
            ),
        );
    }
    // A 401/403 with a valid-looking token usually means the wrong network.
    if matches!(status.as_u16(), 401 | 403) {
        return Check::fail(
            label,
            format!(
                "registry rejected the request ({status}). On the wrong network? \
                 You're on `{network}` — pass `--network mainnet`/`--network testnet`."
            ),
        );
    }
    Check::fail(label, format!("registry returned {status}"))
}

/// Report payout-address coverage without blocking deployment. An address
/// confirmed absent is a warning with the command that completes the optional
/// setup; unsupported registries and unavailable status are informational.
async fn payout_address_check(cfg: Config) -> Check {
    const LABEL: &str = "Payout address (Base USDC)";
    if cfg
        .active_tokens()
        .and_then(|tokens| tokens.access_token.as_deref())
        .is_none()
    {
        return Check::info(
            LABEL,
            "can't check until you're logged in — run `gmcli login`",
        );
    }

    let mut client = RegistryClient::new(cfg);
    if let Err(error) = client.require_capability(PAYOUT_ADDRESS_CAPABILITY).await {
        if error
            .to_string()
            .contains("this registry does not support payout addresses yet")
        {
            return Check::warn(LABEL, error.to_string());
        }
        return Check::info(
            LABEL,
            format!("couldn't check payout-address support: {error}"),
        );
    }

    let status: PayoutAddressStatus = match client.get_payout_address().await {
        Ok(status) => status,
        Err(error) => {
            return Check::info(
                LABEL,
                format!("couldn't read payout-address status: {error}"),
            )
        }
    };
    match status.current {
        Some(current) => Check::pass(
            LABEL,
            format!("{} (Base USDC)", escape_controls(&current.address)),
        ),
        None => Check::warn(
            LABEL,
            "not set — run `gmcli payout-address set <0x…>` to record a coldkey-authorised address",
        ),
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test fixtures panic when their declared setup is unexpectedly invalid"
)]
mod tests {
    use super::{
        azure_change_history_check, azure_check, azure_checks, cloud_deployment_checks,
        cloud_identity_check, cloud_probe_body, cloud_probe_url, deployment_inventory,
        provider_keys_check, unqualified_checks, BedrockAudit, BedrockHistoryAudit,
        BedrockHistoryAuditReport, Check, Status, VerificationFailureKind,
    };
    use gm_azure_verify::{AzureChangeKind, AzureChangeRecord};
    use gm_azure_verify::{AzureProvider, AzureVerifier, AzureVerifyConfig};
    use gm_bedrock_verify::{
        BedrockApiFormat, BedrockBindingEndpoint, BedrockBindingV2, BedrockHistoryEvent,
        BedrockHistoryReadError,
    };
    use gm_miner_cli::config::{Config, ProviderKeys};
    use serde_json::json;
    use wiremock::matchers::{body_json, header, method, path, path_regex, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const C7_NOTE: &str = "C7 Organizations history is informational and is not a complete record; current effective-policy status is checked separately.";

    fn clean_audit(region: &str) -> BedrockAudit {
        BedrockAudit {
            account_id: Some("123456789012".to_owned()),
            principal_arn: Some("arn:aws:iam::123456789012:user/service/gm-miner-serve".to_owned()),
            region: region.to_owned(),
            findings: Vec::new(),
            transient_errors: Vec::new(),
            swept_completely: true,
        }
    }

    fn empty_history(region: &str) -> BedrockHistoryAudit {
        BedrockHistoryAudit {
            region: region.to_owned(),
            findings: Vec::new(),
            informational: Vec::new(),
            read_errors: Vec::new(),
        }
    }

    fn runtime_binding(model: &str, region: &str) -> BedrockBindingV2 {
        BedrockBindingV2 {
            provider: "amazon".to_owned(),
            model: model.to_owned(),
            endpoint: BedrockBindingEndpoint::Runtime,
            api_format: BedrockApiFormat::OpenAiChat,
            upstream_model: format!("global.amazon.{model}"),
            response_model: "raw-bedrock-model".to_owned(),
            region: region.to_owned(),
            verify_regions: vec![region.to_owned()],
            retention_modes: vec!["none".to_owned()],
            revision: 1,
        }
    }

    fn anthropic_runtime_binding(model: &str, region: &str) -> BedrockBindingV2 {
        BedrockBindingV2 {
            provider: "anthropic".to_owned(),
            model: model.to_owned(),
            endpoint: BedrockBindingEndpoint::Runtime,
            api_format: BedrockApiFormat::AnthropicMessages,
            upstream_model: format!("us.anthropic.{model}"),
            response_model: "raw-anthropic-haiku".to_owned(),
            region: region.to_owned(),
            verify_regions: vec![region.to_owned()],
            retention_modes: vec!["aws_review".to_owned()],
            revision: 1,
        }
    }

    #[test]
    fn bedrock_doctor_renders_clean_and_dirty_account_states() {
        let clean = clean_audit("us-east-2");
        let mut clean_checks =
            super::bedrock_audit_checks(&clean, &["default".to_owned(), "none".to_owned()]);
        let binding = runtime_binding("sample-model", "us-east-2");
        clean_checks.push(super::bedrock_model_probe_check(
            &binding,
            super::RuntimeProbe::AmazonChat,
            "us-east-2",
            Ok("raw-bedrock-model".to_owned()),
        ));
        let clean_rendered = clean_checks
            .iter()
            .map(super::Check::render_text)
            .collect::<String>();
        assert!(clean_rendered.contains("Bedrock runtime account"));
        assert!(clean_rendered.contains("account ...9012, user gm-miner-serve"));
        assert!(clean_rendered.contains("no enforced guardrail (account, organization)"));
        assert!(clean_rendered.contains("expected response_model raw-bedrock-model"));
        assert!(clean_rendered.contains("registry-allowed set (default, none)"));
        assert!(!clean_rendered.contains("pending L5"));
        assert!(!clean_rendered.contains("123456789012"));
        assert_eq!(
            super::bedrock_model_probe_check(
                &binding,
                super::RuntimeProbe::AmazonChat,
                "us-east-2",
                Ok("different-response-model".to_owned())
            )
            .status,
            super::Status::Fail
        );

        let dirty = super::BedrockAudit {
            account_id: Some("123456789012".to_owned()),
            principal_arn: Some("arn:aws:iam::123456789012:user/gm-miner-serve".to_owned()),
            region: "us-east-2".to_owned(),
            findings: vec![
                super::BedrockFinding {
                    check: "C1",
                    message: "invocation logging destination cloudWatchConfig is configured"
                        .to_owned(),
                    fix: "aws bedrock delete-model-invocation-logging-configuration --region us-east-2".to_owned(),
                    selector: None,
                },
                super::BedrockFinding {
                    check: "C2",
                    message: "the account data-retention mode is inherit; it must be none"
                        .to_owned(),
                    fix: "aws bedrock put-account-data-retention --mode none --region us-east-2"
                        .to_owned(),
                    selector: None,
                },
            ],
            transient_errors: Vec::new(),
            swept_completely: true,
        };
        let dirty_checks = super::bedrock_audit_checks(&dirty, &["none".to_owned()]);
        let dirty_rendered = dirty_checks
            .iter()
            .map(super::Check::render_text)
            .collect::<String>();
        assert!(dirty_rendered.contains("[!!] Bedrock runtime us-east-2"));
        assert_eq!(
            dirty_checks
                .iter()
                .filter(|check| check.label == "Bedrock runtime us-east-2")
                .count(),
            1
        );
        assert!(dirty_rendered
            .contains("C1: invocation logging destination cloudWatchConfig is configured"));
        assert!(dirty_rendered.contains("C2: the account data-retention mode is inherit"));
        assert!(dirty_rendered.contains(
            "fix: aws bedrock put-account-data-retention --mode none --region us-east-2"
        ));
        assert!(!dirty_rendered.contains("123456789012"));
    }

    #[test]
    fn bedrock_history_doctor_separates_regional_findings_from_c7_information() {
        let report = BedrockHistoryAuditReport {
            audits: vec![BedrockHistoryAudit {
                region: "us-east-2".to_owned(),
                findings: vec![BedrockHistoryEvent {
                    check: "C1",
                    timestamp: history_time("2026-12-08T10:00:00Z"),
                    region: "us-east-2".to_owned(),
                    event_name: "PutModelInvocationLoggingConfiguration".to_owned(),
                    caller_arn: "arn:aws:iam::123456789012:user/operator".to_owned(),
                }],
                informational: Vec::new(),
                read_errors: vec![BedrockHistoryReadError {
                    message: "AWS denied CloudTrail LookupEvents (AccessDeniedException)"
                        .to_owned(),
                    fix:
                        "Grant cloudtrail:LookupEvents to the verification IAM user for us-east-2."
                            .to_owned(),
                    kind: VerificationFailureKind::Definitive,
                }],
            }],
            organization_events: Vec::new(),
            informational: vec![C7_NOTE.to_owned()],
            lookup_count: 17,
        };
        let rendered = super::bedrock_history_checks(&report)
            .iter()
            .map(super::Check::render_text)
            .collect::<String>();
        assert!(rendered.contains("[!!] Bedrock change history us-east-2"));
        assert!(rendered.contains("checks regional capture-setting history"));
        assert!(rendered.contains("2026-12-08T10:00:00Z"));
        assert!(rendered.contains("stays closed until 2027-03-07T10:00:00Z."));
        assert!(rendered.contains("PutModelInvocationLoggingConfiguration"));
        assert!(rendered.contains("arn:aws:iam::123456789012:user/operator"));
        assert!(rendered.contains("Grant cloudtrail:LookupEvents"));
        assert!(rendered.contains("[--] Bedrock C7 Organizations history"));
        assert!(rendered.contains("not a complete record"));
        assert!(rendered.contains("17 LookupEvents requests in this audit"));
        assert!(!rendered.contains("region coverage"));
        assert!(!rendered.contains("enrollment history"));
        assert!(!rendered.contains("organizations:DescribeOrganization"));
        assert!(!rendered.contains("requestParameters"));
        assert!(!rendered.contains("bucketName"));
        assert!(!rendered.contains("delete-model-invocation-logging-configuration"));
    }

    fn history_time(text: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(text)
            .expect("RFC 3339 fixture")
            .with_timezone(&chrono::Utc)
    }

    fn history_with_findings(region: &str, timestamps: &[&str]) -> BedrockHistoryAudit {
        let mut audit = empty_history(region);
        audit.findings = timestamps
            .iter()
            .map(|timestamp| BedrockHistoryEvent {
                check: "C1",
                timestamp: history_time(timestamp),
                region: region.to_owned(),
                event_name: "PutModelInvocationLoggingConfiguration".to_owned(),
                caller_arn: "arn:aws:iam::123456789012:user/operator".to_owned(),
            })
            .collect();
        audit
    }

    #[test]
    fn bedrock_history_doctor_reports_the_latest_clear_date_per_region() {
        let report = BedrockHistoryAuditReport {
            audits: vec![
                history_with_findings(
                    "us-east-2",
                    &["2026-12-07T15:05:05Z", "2026-12-07T15:05:05.125Z"],
                ),
                history_with_findings("us-west-2", &["2024-02-29T00:00:00Z"]),
            ],
            organization_events: Vec::new(),
            informational: Vec::new(),
            lookup_count: 2,
        };
        let rendered = super::bedrock_history_checks(&report)
            .iter()
            .map(super::Check::render_text)
            .collect::<String>();

        for time in [
            "2026-12-07T15:05:05Z",
            "2026-12-07T15:05:05.125Z",
            "2024-02-29T00:00:00Z",
        ] {
            assert!(rendered.contains(&format!(" at {time} ")), "{rendered}");
        }
        let requirements = rendered
            .lines()
            .map(str::trim)
            .filter(|line| line.contains("Runtime serving"))
            .collect::<Vec<_>>();
        let tail = "Serve from an AWS account with no such change in the last 89 days, or wait \
                    until then.";
        assert_eq!(
            requirements,
            [
                format!(
                    "fix: Runtime serving in us-east-2 stays closed until \
                     2027-03-06T15:05:05.125Z. {tail}"
                ),
                format!(
                    "fix: Runtime serving in us-west-2 stays closed until \
                     2024-05-28T00:00:00Z. {tail}"
                ),
            ]
        );
    }

    #[test]
    fn c7_history_event_is_always_rendered_as_incomplete_information() {
        let report = BedrockHistoryAuditReport {
            audits: vec![empty_history("us-east-2")],
            organization_events: vec![BedrockHistoryEvent {
                check: "C7",
                timestamp: history_time("2026-12-08T10:00:00Z"),
                region: "us-east-1".to_owned(),
                event_name: "AttachPolicy".to_owned(),
                caller_arn: "arn:aws:iam::123456789012:user/operator".to_owned(),
            }],
            informational: vec![C7_NOTE.to_owned()],
            lookup_count: 8,
        };
        let checks = super::bedrock_history_checks(&report);
        let c7 = checks
            .iter()
            .find(|check| check.label == "Bedrock C7 Organizations history")
            .expect("C7 always has an information line");
        let rendered = c7.render_text();
        assert_eq!(c7.status, Status::Info);
        assert!(rendered.contains("[--]"));
        assert!(rendered.contains("not a complete record"));
        assert!(rendered.contains("AttachPolicy"));
        assert!(!rendered.contains("[ok]"));
        assert_eq!(checks[0].status, Status::Pass);
    }

    #[tokio::test]
    async fn doctor_records_history_findings_and_probes_only_verified_rows() {
        let report = BedrockHistoryAuditReport {
            audits: vec![BedrockHistoryAudit {
                region: "us-east-2".to_owned(),
                findings: vec![BedrockHistoryEvent {
                    check: "C1",
                    timestamp: history_time("2026-12-07T15:05:05.25Z"),
                    region: "us-east-2".to_owned(),
                    event_name: "PutModelInvocationLoggingConfiguration".to_owned(),
                    caller_arn: "arn:aws:iam::123456789012:user/operator".to_owned(),
                }],
                informational: Vec::new(),
                read_errors: Vec::new(),
            }],
            organization_events: Vec::new(),
            informational: vec![C7_NOTE.to_owned()],
            lookup_count: 1,
        };
        let binding = runtime_binding("sample-model", "us-east-2");
        let other_format = BedrockBindingV2 {
            endpoint: BedrockBindingEndpoint::Mantle,
            model: "mantle-model".to_owned(),
            ..binding.clone()
        };
        let verification_only = BedrockBindingV2 {
            region: "us-west-2".to_owned(),
            verify_regions: vec!["us-west-2".to_owned(), "us-east-2".to_owned()],
            ..binding.clone()
        };
        let mut unverified = binding.clone();
        unverified.model = "needs-another-region".to_owned();
        unverified.verify_regions.push("us-west-2".to_owned());
        let mut probes = 0;
        let mut checks = Vec::new();
        let audit = clean_audit("us-east-2");
        let modes = &binding.retention_modes;
        let mut verified = std::collections::BTreeSet::new();
        let mut clean = report.clone();
        clean.audits = vec![empty_history(&audit.region)];
        assert!(super::record_bedrock_audit(
            &audit,
            modes,
            Ok(clean),
            &mut checks
        ));
        assert!(!super::record_bedrock_audit(
            &audit,
            modes,
            Err(anyhow::anyhow!("unavailable")),
            &mut checks
        ));
        if super::record_bedrock_audit(&audit, modes, Ok(report), &mut checks) {
            verified.insert(audit.region.clone());
        }
        let eligible = runtime_binding("eligible", "us-west-2");
        verified.insert(eligible.region.clone());
        checks.extend(
            super::bedrock_probes(
                &[
                    binding,
                    verification_only,
                    other_format,
                    unverified,
                    eligible,
                ],
                &verified,
                false,
                |_| async { Ok(()) },
                |_, _| {
                    probes += 1;
                    async { Ok("raw-bedrock-model".to_owned()) }
                },
            )
            .await,
        );

        assert_eq!(probes, 1);
        assert!(checks.iter().any(|check| {
            check.label == "Bedrock change history us-east-2" && check.is_failure()
        }));
        assert_eq!(
            checks
                .iter()
                .find(|check| check.label == "Bedrock binding amazon/eligible")
                .expect("probe result is appended for this binding")
                .status,
            Status::Pass
        );
    }

    #[tokio::test]
    async fn doctor_rechecks_each_region_before_each_billable_probe() {
        let mut binding = runtime_binding("sample-model", "us-east-2");
        binding.verify_regions.push("us-west-2".to_owned());
        let mut other = binding.clone();
        other.model = "other-model".to_owned();
        let mut probes = 0;
        let mut west_checks = 0;
        let verified = binding.verify_regions.iter().cloned().collect();
        let checks = super::bedrock_probes(
            &[binding, other],
            &verified,
            false,
            |region| {
                if region == "us-west-2" {
                    west_checks += 1;
                }
                let changed = west_checks > 1;
                async move {
                    anyhow::ensure!(!changed, "account mode changed");
                    Ok(())
                }
            },
            |_, _| {
                probes += 1;
                async { Ok("raw-bedrock-model".to_owned()) }
            },
        )
        .await;
        assert_eq!(probes, 1);
        assert!(checks.iter().any(Check::is_failure));
    }

    #[tokio::test]
    async fn doctor_probes_anthropic_runtime_messages_rows() {
        let binding = anthropic_runtime_binding("claude-haiku-5-5", "us-east-1");
        assert!(super::probe_kind(&binding, false).is_none());
        let mut probes = 0;
        let checks = super::bedrock_probes(
            &[binding],
            &std::collections::BTreeSet::from(["us-east-1".to_owned()]),
            true,
            |_| async { Ok(()) },
            |_, _| {
                probes += 1;
                async { Ok("raw-anthropic-haiku".to_owned()) }
            },
        )
        .await;
        assert_eq!(probes, 1);
        assert_eq!(
            checks
                .iter()
                .find(|check| check.label == "Bedrock binding anthropic/claude-haiku-5-5")
                .expect("Messages probe check")
                .status,
            Status::Pass
        );
    }

    fn cfg(keys: ProviderKeys) -> Config {
        Config {
            provider_keys: Some(keys),
            ..Default::default()
        }
    }

    #[test]
    fn payout_address_warning_does_not_block_doctor() {
        let check = Check::warn("Payout address", "not set");
        assert_eq!(check.status, Status::Warn);
        assert!(!check.is_failure());
    }

    #[test]
    fn cloud_key_without_selector_is_not_usable() {
        let check = provider_keys_check(&cfg(ProviderKeys {
            bedrock_api_key: Some("bedrock-key".to_owned()),
            ..ProviderKeys::default()
        }));

        assert_eq!(check.status, Status::Fail);
        assert!(check.label.contains("Provider keys usable"));
        assert!(
            check.note.contains("no usable provider keys"),
            "got: {}",
            check.note
        );
    }

    #[test]
    fn selected_bedrock_without_region_fails_upstream_validation() {
        let check = provider_keys_check(&cfg(ProviderKeys {
            anthropic_upstream: Some("bedrock".to_owned()),
            bedrock_api_key: Some("bedrock-key".to_owned()),
            ..ProviderKeys::default()
        }));

        assert_eq!(check.status, Status::Fail);
        assert!(check.label.contains("Provider upstream config"));
        assert!(
            check.note.contains("--bedrock-region"),
            "got: {}",
            check.note
        );
    }

    #[test]
    fn complete_bedrock_config_passes() {
        let check = provider_keys_check(&cfg(ProviderKeys {
            anthropic_upstream: Some("bedrock".to_owned()),
            bedrock_region: Some("us-east-1".to_owned()),
            bedrock_api_key: Some("bedrock-key".to_owned()),
            ..ProviderKeys::default()
        }));

        assert_eq!(check.status, Status::Pass);
        assert!(check.note.contains("upstream config valid"));
    }

    #[test]
    fn complete_azure_config_passes() {
        let check = provider_keys_check(&cfg(ProviderKeys {
            openai_upstream: Some("azure".to_owned()),
            azure_openai_endpoint: Some("https://acct.openai.azure.com".to_owned()),
            azure_openai_api_key: Some("azure-key".to_owned()),
            azure_tenant_id: Some("tenant".to_owned()),
            azure_subscription_id: Some("sub".to_owned()),
            azure_resource_group: Some("rg".to_owned()),
            azure_client_id: Some("client".to_owned()),
            azure_client_secret: Some("secret".to_owned()),
            ..ProviderKeys::default()
        }));

        assert_eq!(check.status, Status::Pass);
        assert!(check.note.contains("upstream config valid"));
    }

    fn complete_foundry_keys() -> ProviderKeys {
        ProviderKeys {
            anthropic_upstream: Some("foundry".to_owned()),
            azure_foundry_endpoint: Some("https://acct.services.ai.azure.com".to_owned()),
            azure_foundry_api_key: Some("foundry-key".to_owned()),
            azure_foundry_tenant_id: Some("tenant".to_owned()),
            azure_foundry_subscription_id: Some("sub".to_owned()),
            azure_foundry_resource_group: Some("rg".to_owned()),
            azure_foundry_client_id: Some("client".to_owned()),
            azure_foundry_client_secret: Some("secret".to_owned()),
            ..ProviderKeys::default()
        }
    }

    #[test]
    fn complete_foundry_config_passes() {
        let check = provider_keys_check(&cfg(complete_foundry_keys()));
        assert_eq!(check.status, Status::Pass);
        assert!(check.note.contains("upstream config valid"));
    }

    #[test]
    fn cloud_probe_body_uses_the_canonical_deployment_name() {
        let (path, body) = cloud_probe_body(AzureProvider::Foundry, "claude-sonnet-4-6");
        assert_eq!(path, "/anthropic/v1/messages");
        assert_eq!(body["model"], "claude-sonnet-4-6");
        assert_eq!(body["max_tokens"], 1);
    }

    #[test]
    fn openai_probe_body_budgets_for_reasoning_models() {
        let (path, body) = cloud_probe_body(AzureProvider::OpenAi, "gpt-5.4-mini");
        assert_eq!(path, "/openai/v1/chat/completions");
        assert_eq!(body["model"], "gpt-5.4-mini");
        assert_eq!(body["max_completion_tokens"], 256);
    }

    #[test]
    fn cloud_probe_url_discards_endpoint_path_query_and_fragment() {
        let url = cloud_probe_url(
            "https://acct.openai.azure.com/old/path?api-version=1#fragment",
            "/openai/v1/chat/completions",
        )
        .expect("url");
        assert_eq!(
            url.as_str(),
            "https://acct.openai.azure.com/openai/v1/chat/completions"
        );
    }

    #[test]
    fn cloud_probe_url_uses_the_same_https_port_as_the_data_plane() {
        let url = cloud_probe_url(
            "https://acct.services.ai.azure.com:8443/old/path",
            "/anthropic/v1/messages",
        )
        .expect("url");
        assert_eq!(
            url.as_str(),
            "https://acct.services.ai.azure.com/anthropic/v1/messages"
        );
        assert_eq!(url.port_or_known_default(), Some(443));
    }

    #[tokio::test]
    async fn cloud_identity_check_sends_one_canonical_probe_and_checks_echo() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/openai/v1/chat/completions"))
            .and(header("api-key", "azure-key"))
            .and(body_json(json!({
                "model": "gpt-5.5",
                "messages": [{"role": "user", "content": "Reply with one token."}],
                "max_completion_tokens": 256,
                "stream": false,
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "model": "gpt-5.5-2026-04-23",
                "choices": [{"message": {"content": ""}, "finish_reason": "length"}]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let keys = ProviderKeys {
            openai_upstream: Some("azure".to_owned()),
            azure_openai_endpoint: Some(server.uri()),
            azure_openai_api_key: Some("azure-key".to_owned()),
            ..ProviderKeys::default()
        };
        let checks = [
            cloud_identity_check(
                &gm_miner_cli::client::build_http_client().expect("client"),
                AzureProvider::OpenAi,
                keys.azure_openai_endpoint.as_deref().expect("endpoint"),
                "azure-key",
                "gpt-5.5",
            )
            .await,
            unqualified_checks(Some(&keys)).remove(0),
        ];
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].status, Status::Pass);
        assert!(checks[0].note.contains("deployment=gpt-5.5"));
        assert!(checks[0].note.contains("echo=gpt-5.5-2026-04-23"));
        assert_eq!(checks[1].status, Status::Info);
    }

    const OUTPUT_LIMIT_MESSAGE: &str = "Could not finish the message because max_tokens or \
        model output limit was reached.";

    fn output_limit_error(message: &str) -> serde_json::Value {
        json!({"error": {
            "message": message,
            "type": "invalid_request_error",
            "param": null,
            "code": null,
        }})
    }

    async fn probe_response(provider: AzureProvider, status: u16, body: &str) -> super::Check {
        let server = MockServer::start().await;
        let (probe_path, _) = cloud_probe_body(provider, "gpt-5.4-mini");
        Mock::given(method("POST"))
            .and(path(probe_path))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .expect(1)
            .mount(&server)
            .await;
        cloud_identity_check(
            &gm_miner_cli::client::build_http_client().expect("client"),
            provider,
            &server.uri(),
            "azure-key",
            "gpt-5.4-mini",
        )
        .await
    }

    #[tokio::test]
    async fn cloud_identity_check_treats_reasoning_budget_exhaustion_as_inconclusive() {
        for suffix in [
            "",
            " Please try again with higher max_tokens.",
            " Please try again with a higher max_tokens.",
        ] {
            let body = output_limit_error(&format!("{OUTPUT_LIMIT_MESSAGE}{suffix}"));
            // Exercise JSON escapes and message whitespace, not raw-body matching.
            let body = body
                .to_string()
                .replace("max_tokens", "max_\\u0074okens")
                .replace("model output", "model\\noutput");
            let check = probe_response(AzureProvider::OpenAi, 400, &body).await;
            assert_eq!(check.status, Status::Info, "{body}");
            assert!(!check.is_failure());
            assert!(check.note.contains("inconclusive"), "{}", check.note);
            assert!(
                check.note.contains("identity remains unverified"),
                "{}",
                check.note
            );
        }
    }

    #[tokio::test]
    async fn cloud_identity_check_still_fails_other_errors() {
        let known = output_limit_error(OUTPUT_LIMIT_MESSAGE);
        for body in [
            output_limit_error("Unrecognized request argument supplied: temperature").to_string(),
            "not JSON".to_owned(),
        ] {
            let check = probe_response(AzureProvider::OpenAi, 400, &body).await;
            assert_eq!(check.status, Status::Fail, "{body}");
            assert!(check.note.contains("400"), "{}", check.note);
        }
        for status in [401, 403, 404, 429, 500, 503] {
            let check = probe_response(AzureProvider::OpenAi, status, &known.to_string()).await;
            assert_eq!(check.status, Status::Fail, "HTTP {status}");
        }
        let check = probe_response(AzureProvider::Foundry, 400, &known.to_string()).await;
        assert_eq!(check.status, Status::Fail);
    }

    #[tokio::test]
    async fn cloud_identity_check_still_requires_matching_echo_on_success() {
        for body in [
            output_limit_error(OUTPUT_LIMIT_MESSAGE),
            json!({"choices": []}),
            json!({"model": "gpt-5.4"}),
        ] {
            let check = probe_response(AzureProvider::OpenAi, 200, &body.to_string()).await;
            assert_eq!(check.status, Status::Fail, "{body}");
        }
    }

    #[tokio::test]
    async fn cloud_identity_check_rejects_duplicate_model_echo_keys() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/openai/v1/chat/completions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"{"model":"gpt-5.5","model":"other"}"#),
            )
            .mount(&server)
            .await;

        let keys = ProviderKeys {
            openai_upstream: Some("azure".to_owned()),
            azure_openai_endpoint: Some(server.uri()),
            azure_openai_api_key: Some("azure-key".to_owned()),
            ..ProviderKeys::default()
        };
        let checks = [
            cloud_identity_check(
                &gm_miner_cli::client::build_http_client().expect("client"),
                AzureProvider::OpenAi,
                keys.azure_openai_endpoint.as_deref().expect("endpoint"),
                "azure-key",
                "gpt-5.5",
            )
            .await,
            unqualified_checks(Some(&keys)).remove(0),
        ];
        assert_eq!(
            checks.len(),
            2,
            "the qualified check plus skipped Responses"
        );
        assert_eq!(checks[0].status, Status::Fail);
        assert!(checks[0].note.contains("duplicate field `model`"));
        assert_eq!(checks[1].status, Status::Info);
        assert!(checks[1].note.contains("skipped"));
    }

    #[tokio::test]
    async fn cloud_identity_probe_does_not_follow_cross_host_redirect() {
        let origin = MockServer::start().await;
        let target = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/openai/v1/chat/completions"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/redirect-target", target.uri())),
            )
            .mount(&origin)
            .await;

        let keys = ProviderKeys {
            openai_upstream: Some("azure".to_owned()),
            azure_openai_endpoint: Some(origin.uri()),
            azure_openai_api_key: Some("azure-key".to_owned()),
            ..ProviderKeys::default()
        };
        let checks = [
            cloud_identity_check(
                &gm_miner_cli::client::build_http_client().expect("client"),
                AzureProvider::OpenAi,
                keys.azure_openai_endpoint.as_deref().expect("endpoint"),
                "azure-key",
                "gpt-5.5",
            )
            .await,
            unqualified_checks(Some(&keys)).remove(0),
        ];
        assert_eq!(checks[0].status, Status::Fail);
        assert!(target
            .received_requests()
            .await
            .expect("requests")
            .is_empty());
    }

    #[tokio::test]
    async fn invalid_runtime_keys_fail_before_registry_or_provider_requests() {
        for (id, secret) in [
            ("invalid-id", "secretValue"),
            ("AKIAEXAMPLE", "bad;secret"),
            ("AKIAEXAMPLE", "bad secret"),
            ("AKIAEXAMPLE", "bad=secret"),
        ] {
            let keys = ProviderKeys {
                bedrock_runtime_access_key_id: Some(id.to_owned()),
                bedrock_runtime_secret_access_key: Some(secret.to_owned()),
                ..ProviderKeys::default()
            };
            let mut fetched = false;
            let checks = super::bedrock_checks(Some(&keys), super::Network::Mainnet, async |_| {
                fetched = true;
                Ok(Vec::new())
            })
            .await;
            assert!(!fetched);
            assert!(matches!(checks.as_slice(), [check] if check.is_failure()));
            let output = checks[0].render_text();
            assert!(!output.contains(id) && !output.contains(secret));
        }
    }

    #[tokio::test]
    async fn mantle_only_doctor_does_not_fetch_runtime_bindings() {
        let keys = ProviderKeys {
            anthropic_upstream: Some("bedrock".to_owned()),
            bedrock_region: Some("us-east-1".to_owned()),
            bedrock_api_key: Some("mantle-key".to_owned()),
            ..ProviderKeys::default()
        };
        let mut fetched = false;
        let checks = super::bedrock_checks(Some(&keys), super::Network::Mainnet, async |_| {
            fetched = true;
            Ok(Vec::new())
        })
        .await;
        assert!(!fetched);
        assert!(checks.is_empty());
    }

    #[tokio::test]
    async fn bedrock_surface_is_reported_skipped_without_a_probe() {
        let checks = unqualified_checks(Some(&ProviderKeys {
            anthropic_upstream: Some("bedrock".to_owned()),
            bedrock_region: Some("us-east-1".to_owned()),
            bedrock_api_key: Some("bedrock-key".to_owned()),
            ..ProviderKeys::default()
        }));

        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, Status::Info);
        assert!(checks[0].note.contains("skipped"));
        assert!(checks[0]
            .note
            .contains("does not send Mantle model requests"));
        assert!(checks[0].note.contains("raw Mantle model identity"));
    }

    #[test]
    fn foundry_without_arm_credentials_fails_upstream_validation() {
        let mut keys = complete_foundry_keys();
        keys.azure_foundry_client_secret = None;
        let check = provider_keys_check(&cfg(keys));

        assert_eq!(check.status, Status::Fail);
        assert!(
            check.note.contains("--azure-foundry-client-secret"),
            "{}",
            check.note
        );
    }

    #[test]
    fn foundry_endpoint_outside_services_ai_fails_upstream_validation() {
        let mut keys = complete_foundry_keys();
        keys.azure_foundry_endpoint = Some("https://acct.openai.azure.com".to_owned());
        let check = provider_keys_check(&cfg(keys));

        assert_eq!(check.status, Status::Fail);
        assert!(
            check.note.contains("services.ai.azure.com"),
            "{}",
            check.note
        );
    }

    /// The ARM resource id of the account the fixtures describe. ARM returns it
    /// on the account body, and every scoped read hangs off it.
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

    async fn mount_get(server: &MockServer, at: &str, body: serde_json::Value) {
        if at == ACCOUNT_PATH {
            mount_activity_log(server).await;
        }
        Mock::given(method("GET"))
            .and(path(at.to_owned()))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    async fn mount_activity_log(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path_regex(
                r"^/subscriptions/[^/]+/providers/Microsoft\.Insights/eventtypes/management/values$",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": []})))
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

    fn timestamp_ago(seconds: i64) -> String {
        (chrono::Utc::now() - chrono::Duration::seconds(seconds))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    }

    /// An `AIServices` account with one project `p1`, whose account-scoped and
    /// project-scoped connection lists are whatever the test says they are.
    ///
    /// Note the account body reports `properties.endpoint` on
    /// `cognitiveservices.azure.com` while the miner talks to
    /// `services.ai.azure.com` — that is what a live Foundry account returns,
    /// and it must still bind.
    async fn foundry_arm(
        connections: serde_json::Value,
        project_connections: serde_json::Value,
    ) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"access_token": "arm-token"})),
            )
            .mount(&server)
            .await;
        mount_get(
            &server,
            ACCOUNT_PATH,
            json!({
                "id": ACCOUNT_PATH,
                "kind": "AIServices",
                "properties": {
                    "customSubDomainName": "acct",
                    "endpoint": "https://acct.cognitiveservices.azure.com/",
                    "raiMonitorConfig": null,
                    "userOwnedStorage": []
                }
            }),
        )
        .await;
        // Verbatim from a live account: ARM qualifies a project's `name` with
        // its account. The sweep must address it as `/projects/p1` all the same
        // — the mounts below are the only paths that exist on this stub, so a
        // regression to `/projects/acct/p1` shows up as a 404, not a silent pass.
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/projects"),
            json!({"value": [{"name": "acct/p1", "properties": {}}]}),
        )
        .await;
        let empty = json!({"value": []});
        for at in [
            format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            format!("{ACCOUNT_PATH}/capabilityHosts"),
            format!("{ACCOUNT_PATH}/projects/p1{DIAGNOSTICS}"),
            format!("{ACCOUNT_PATH}/projects/p1/capabilityHosts"),
        ] {
            mount_get(&server, &at, empty.clone()).await;
        }
        mount_get(&server, &format!("{ACCOUNT_PATH}/connections"), connections).await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/projects/p1/connections"),
            project_connections,
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            json!({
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
            }),
        )
        .await;
        server
    }

    #[tokio::test]
    async fn doctor_reports_rejected_rai_policy_with_portal_and_arm_fixes() {
        let server = MockServer::start().await;
        mount_activity_log(&server).await;
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"access_token": "arm-token"})),
            )
            .mount(&server)
            .await;
        mount_get(
            &server,
            ACCOUNT_PATH,
            json!({
                "id": ACCOUNT_PATH,
                "kind": "OpenAI",
                "properties": {
                    "customSubDomainName": "acct",
                    "endpoint": "https://acct.openai.azure.com/"
                }
            }),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}{DIAGNOSTICS}"),
            json!({"value": []}),
        )
        .await;
        mount_get(
            &server,
            &format!("{ACCOUNT_PATH}/deployments"),
            json!({"value": [{
                "name": "gpt-5.5",
                "properties": {
                    "model": {"format": "OpenAI", "name": "gpt-5.5"},
                    "raiPolicyName": "policy"
                }
            }]}),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(format!("{ACCOUNT_PATH}/raiPolicies/policy")))
            .and(query_param("api-version", "2026-11-01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "policy",
                "properties": {
                    "mode": "Asynchronous_filter",
                    "contentFilters": [{
                        "name": "PII",
                        "enabled": true,
                        "blocking": true,
                        "source": "Completion"
                    }]
                }
            })))
            .mount(&server)
            .await;

        let target = AzureVerifyConfig {
            provider: AzureProvider::OpenAi,
            endpoint: "https://acct.openai.azure.com".to_owned(),
            tenant_id: "tenant".to_owned(),
            subscription_id: "sub".to_owned(),
            resource_group: "rg".to_owned(),
            client_id: "client".to_owned(),
            client_secret: "secret".to_owned(),
        };
        let checks = azure_check(
            &verifier_for(&server),
            &target,
            &reqwest::Client::new(),
            None,
        )
        .await;

        assert_eq!(checks[0].status, Status::Fail);
        assert!(
            checks[0].note.contains("PII filtering"),
            "{}",
            checks[0].note
        );
        assert!(checks[0]
            .note
            .contains("Azure AI Foundry > Content filters"));
        assert!(checks[0].note.contains("properties.contentFilters"));
    }

    fn verifier_for(server: &MockServer) -> AzureVerifier {
        AzureVerifier::with_endpoints(reqwest::Client::new(), server.uri(), server.uri())
    }

    /// A connection's `name` comes back unqualified — unlike a project's, which
    /// ARM prefixes with its account (see `ArmChildResource::leaf_name`). The
    /// live example in `docs/foundry-setup.md` is a bare
    /// `hello0323resourceappiafzvcx`, so the delete URL interpolates it as-is.
    fn app_insights_connection() -> serde_json::Value {
        json!({"value": [{"name": "telemetry", "properties": {"category": "AppInsights"}}]})
    }

    /// Doctor must audit exactly the bytes `render_env_file` ships. A secret
    /// stored with a stray space is shipped with it and rejected by Entra in the
    /// CVM, so doctor must carry it through and fail the same way — normalizing
    /// it here would manufacture the "doctor PASS, attestd fail" drift the
    /// shared crate exists to prevent.
    #[test]
    fn azure_targets_pass_credentials_through_verbatim() {
        let mut keys = complete_foundry_keys();
        keys.azure_foundry_client_secret = Some("  secret-with-space  ".to_owned());
        keys.azure_foundry_endpoint = Some(" https://acct.services.ai.azure.com ".to_owned());

        let targets = super::azure_targets(&keys);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].client_secret, "  secret-with-space  ");
        assert_eq!(targets[0].endpoint, " https://acct.services.ai.azure.com ");
    }

    #[test]
    fn guids_are_redacted_from_azure_error_output() {
        let redacted = super::redact_ids(
            "POST https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/oauth2/v2.0/token: \
             AADSTS7000222: client secret expired",
        );

        assert!(!redacted.contains("72f988bf"), "{redacted}");
        assert!(redacted.contains("<redacted>"), "{redacted}");
        // Still actionable: the code that tells the operator what to fix stays.
        assert!(redacted.contains("AADSTS7000222"), "{redacted}");
        assert_eq!(super::redact_ids("no ids here"), "no ids here");
    }

    #[tokio::test]
    async fn doctor_lists_arm_inventory_and_probes_only_honest_catalog_deployments_once() {
        let empty = json!({"value": []});
        let server = foundry_arm(empty.clone(), empty).await;
        let deployments = json!({"value": [
            {"name":"claude-sonnet-4-6","properties":{"model":{"format":"Anthropic","name":"claude-sonnet-4-6","version":"1"}}},
            {"name":"claude-opus-4-6","properties":{"model":{"format":"Anthropic","name":"claude-opus-4-6","version":"2"}}},
            {"name":"claude-haiku-4-5","properties":{"model":{"format":"Anthropic","name":"claude-sonnet-4-6","version":"3"}}},
            {"name":"claude-opus-4-7","properties":{"model":{"format":"OpenAI","name":"claude-opus-4-7","version":"4"}}},
            {"name":"private-sandbox","properties":{"model":{"format":"Anthropic","name":"claude-opus-4-6","version":"5"}}}
        ]});
        Mock::given(method("GET"))
            .and(path(format!("{ACCOUNT_PATH}/deployments")))
            .respond_with(ResponseTemplate::new(200).set_body_json(deployments))
            .with_priority(1)
            .mount(&server)
            .await;
        let mut target = foundry_target();
        let audit = verifier_for(&server)
            .audit_target(&target)
            .await
            .expect("ARM audit");
        assert_eq!(audit.deployments.len(), 5);
        assert_eq!(audit.findings.len(), 2);
        let inventory = deployment_inventory(&audit.deployments, target.provider);
        assert_eq!(inventory.note.matches("INVALID:").count(), 2);
        for deployment in &audit.deployments {
            assert!(inventory.note.contains(&deployment.name));
            assert!(inventory
                .note
                .contains(deployment.version.as_deref().expect("version")));
        }
        let upstream = MockServer::start().await;
        for model in ["claude-sonnet-4-6", "claude-opus-4-6"] {
            Mock::given(method("POST"))
                .and(path("/anthropic/v1/messages"))
                .and(header("x-api-key", "foundry-key"))
                .and(header("anthropic-version", "2023-06-01"))
                .and(body_json(json!({"model":model,"max_tokens":1,"messages":[{"role":"user","content":"Reply with one token."}]})))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"model":model})))
                .expect(1).mount(&upstream).await;
        }
        target.endpoint = upstream.uri();
        let checks = cloud_deployment_checks(
            &reqwest::Client::new(),
            &target,
            "foundry-key",
            &audit.deployments,
        )
        .await;
        assert_eq!(checks.len(), 2);
        assert!(checks.iter().all(|check| !check.is_failure()));
        assert!(checks[0]
            .note
            .contains("deployment=claude-sonnet-4-6 echo=claude-sonnet-4-6"));
        assert!(checks[1]
            .note
            .contains("deployment=claude-opus-4-6 echo=claude-opus-4-6"));
        assert_eq!(
            upstream.received_requests().await.expect("requests").len(),
            2
        );
    }

    #[tokio::test]
    async fn a_clean_foundry_account_passes_the_owner_capture_preflight() {
        let empty = json!({"value": []});
        let server = foundry_arm(empty.clone(), empty).await;
        let checks = azure_check(
            &verifier_for(&server),
            &foundry_target(),
            &reqwest::Client::new(),
            None,
        )
        .await;
        let check = &checks[0];

        assert_eq!(check.status, Status::Pass, "{}", check.note);
        assert!(check.label.contains("Microsoft Foundry"), "{}", check.label);
        assert!(
            check.note.contains("acct.services.ai.azure.com") && check.note.contains("1 project"),
            "{}",
            check.note
        );
        assert!(
            check.note.contains("change history clean"),
            "{}",
            check.note
        );
        assert_eq!(checks[1].status, Status::Pass, "{}", checks[1].note);
        assert!(checks[1]
            .note
            .contains("no capture-setting changes recorded in the last 90 days"));
    }

    #[tokio::test]
    async fn doctor_lists_recent_diagnostic_setting_changes() {
        let empty = json!({"value": []});
        let server = foundry_arm(empty.clone(), empty).await;
        let timestamp = timestamp_ago(120);
        let event = json!({
            "authorization": {"action": "Microsoft.Insights/diagnosticSettings/write"},
            "operationId": "diagnostic-change",
            "resourceId": format!("{ACCOUNT_PATH}/providers/Microsoft.Insights/diagnosticSettings/telemetry"),
            "status": {"value": "Succeeded"},
            "eventTimestamp": timestamp
        });
        override_activity_log(
            &server,
            ResponseTemplate::new(200).set_body_json(json!({"value": [event]})),
        )
        .await;

        let checks = azure_check(
            &verifier_for(&server),
            &foundry_target(),
            &reqwest::Client::new(),
            None,
        )
        .await;

        assert_eq!(checks[0].status, Status::Fail);
        assert!(checks[0]
            .note
            .contains("Microsoft.Insights/diagnosticSettings/write"));
        assert!(checks[0].note.contains("diagnosticSettings/telemetry"));
        assert!(checks[0].note.contains(&timestamp));
    }

    #[tokio::test]
    async fn doctor_lists_both_recent_connection_changes() {
        let empty = json!({"value": []});
        let server = foundry_arm(empty.clone(), empty).await;
        let timestamp = timestamp_ago(120);
        let events = [
            (
                "Microsoft.CognitiveServices/accounts/connections/write",
                "write",
            ),
            (
                "Microsoft.CognitiveServices/accounts/connections/delete",
                "delete",
            ),
        ]
        .into_iter()
        .map(|(operation, id)| {
            json!({
                "authorization": {"action": operation},
                "operationId": id,
                "resourceId": format!("{ACCOUNT_PATH}/connections/telemetry"),
                "status": {"value": "Succeeded"},
                "eventTimestamp": timestamp
            })
        })
        .collect::<Vec<_>>();
        override_activity_log(
            &server,
            ResponseTemplate::new(200).set_body_json(json!({"value": events})),
        )
        .await;

        let checks = azure_check(
            &verifier_for(&server),
            &foundry_target(),
            &reqwest::Client::new(),
            None,
        )
        .await;

        assert_eq!(checks[0].status, Status::Fail);
        assert!(checks[0]
            .note
            .contains("Microsoft.CognitiveServices/accounts/connections/write"));
        assert!(checks[0]
            .note
            .contains("Microsoft.CognitiveServices/accounts/connections/delete"));
        assert!(checks[0].note.contains("connections/telemetry"));
    }

    #[tokio::test]
    async fn doctor_lists_informational_and_older_capture_changes() {
        let empty = json!({"value": []});
        let server = foundry_arm(empty.clone(), empty).await;
        let recent = timestamp_ago(120);
        let older = timestamp_ago(2 * 60 * 60);
        let events = json!({"value": [
            {
                "authorization": {"action": "Microsoft.CognitiveServices/accounts/deployments/write"},
                "operationId": "deployment-change",
                "resourceId": format!("{ACCOUNT_PATH}/deployments/model-a"),
                "status": {"value": "Succeeded"},
                "eventTimestamp": recent
            },
            {
                "authorization": {"action": "Microsoft.CognitiveServices/accounts/connections/delete"},
                "operationId": "older-connection-change",
                "resourceId": format!("{ACCOUNT_PATH}/connections/telemetry"),
                "status": {"value": "Succeeded"},
                "eventTimestamp": older
            }
        ]});
        override_activity_log(&server, ResponseTemplate::new(200).set_body_json(events)).await;
        let verifier = verifier_for(&server);
        verifier
            .verify_target(&foundry_target())
            .await
            .expect("informational and older capture records do not fail the gate");

        let checks = azure_check(&verifier, &foundry_target(), &reqwest::Client::new(), None).await;

        assert_eq!(checks[0].status, Status::Pass, "{}", checks[0].note);
        assert_eq!(checks[1].status, Status::Info);
        assert!(checks[1].note.contains("deployments/write"));
        assert!(checks[1].note.contains("model-a (Succeeded)"));
        assert!(checks[1].note.contains("connections/delete"));
        assert!(checks[1].note.contains("telemetry (Succeeded)"));
    }

    #[tokio::test]
    async fn doctor_history_line_limits_and_sorts_records() {
        let empty = json!({"value": []});
        let server = foundry_arm(empty.clone(), empty).await;
        let mut report = verifier_for(&server)
            .audit_target(&foundry_target())
            .await
            .expect("clean account");
        report.change_history = (0..12)
            .map(|index| AzureChangeRecord {
                operation: format!("operation-{index}"),
                resource_id: format!("{ACCOUNT_PATH}/projects/project-{index}"),
                event_timestamp: format!("2026-12-08T10:{index:02}:00Z"),
                status: "Succeeded".to_owned(),
                kind: AzureChangeKind::Project,
            })
            .collect();

        let check = azure_change_history_check(&report);

        assert_eq!(check.status, Status::Info);
        assert!(check.note.contains("operation-11"));
        assert!(check.note.contains("(+2 more)"));
        assert!(!check.note.contains("operation-0"));
    }

    /// The default state of a portal-created Foundry resource: Azure attaches an
    /// Application Insights connection on its own. attestd refuses to boot on it,
    /// so doctor must catch it — and hand over the delete.
    #[tokio::test]
    async fn an_app_insights_connection_on_the_account_fails_with_its_delete_command() {
        let server = foundry_arm(app_insights_connection(), json!({"value": []})).await;
        let check = azure_check(
            &verifier_for(&server),
            &foundry_target(),
            &reqwest::Client::new(),
            None,
        )
        .await
        .remove(0);

        assert_eq!(check.status, Status::Fail);
        assert!(check.note.contains("AppInsights"), "{}", check.note);
        assert!(check.note.contains("crashloop"), "{}", check.note);
        assert!(
            check.note.contains(&format!(
                "az rest --method delete --url \"https://management.azure.com{ACCOUNT_PATH}/connections/telemetry?api-version="
            )),
            "{}",
            check.note
        );
    }

    /// A connection hung off the *project* is the one an account-only sweep
    /// would miss — and it is the project the data plane routes through.
    #[tokio::test]
    async fn a_project_scoped_connection_is_caught() {
        let server = foundry_arm(json!({"value": []}), app_insights_connection()).await;
        let check = azure_check(
            &verifier_for(&server),
            &foundry_target(),
            &reqwest::Client::new(),
            None,
        )
        .await
        .remove(0);

        assert_eq!(check.status, Status::Fail);
        assert!(check.note.contains("project 'p1'"), "{}", check.note);
        assert!(
            check.note.contains(&format!(
                "https://management.azure.com{ACCOUNT_PATH}/projects/p1/connections/telemetry"
            )),
            "{}",
            check.note
        );
    }

    /// Expired service-principal credentials are an actionable doctor failure,
    /// not a panic and not a silent pass.
    #[tokio::test]
    async fn rejected_service_principal_credentials_fail_actionably() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tenant/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(401).set_body_json(
                json!({"error": "invalid_client", "error_description": "AADSTS7000222"}),
            ))
            .mount(&server)
            .await;

        let check = azure_check(
            &verifier_for(&server),
            &foundry_target(),
            &reqwest::Client::new(),
            None,
        )
        .await
        .remove(0);
        assert_eq!(check.status, Status::Fail);
        assert!(check.note.contains("couldn't verify"), "{}", check.note);
        assert!(check.note.contains("service principal"), "{}", check.note);
    }

    /// No Azure-backed upstream: nothing to verify, and nothing to report.
    /// The check is skipped, never failed — and never dials out.
    #[tokio::test]
    async fn a_non_azure_config_skips_the_azure_preflight() {
        let direct = ProviderKeys {
            anthropic: Some("sk-ant-key".to_owned()),
            anthropic_upstream: Some("direct".to_owned()),
            ..ProviderKeys::default()
        };
        assert!(azure_checks(Some(&direct)).await.is_empty());
        assert!(azure_checks(None).await.is_empty());

        // Nor does a stray Azure key without the selector make a target: only
        // the selector puts an account in the request path.
        let unselected = ProviderKeys {
            azure_foundry_endpoint: Some("https://acct.services.ai.azure.com".to_owned()),
            azure_foundry_api_key: Some("foundry-key".to_owned()),
            ..ProviderKeys::default()
        };
        assert!(azure_checks(Some(&unselected)).await.is_empty());
    }

    /// A selected upstream whose ARM credentials are half-configured has nothing
    /// to verify *with*; `provider_keys_check` is what names the missing flag.
    #[tokio::test]
    async fn an_incomplete_azure_target_is_left_to_the_provider_keys_check() {
        let mut keys = complete_foundry_keys();
        keys.azure_foundry_client_secret = None;
        assert!(azure_checks(Some(&keys)).await.is_empty());
        assert_eq!(provider_keys_check(&cfg(keys)).status, Status::Fail);
    }

    #[test]
    fn bedrock_history_range_is_printed_as_its_own_doctor_line() {
        let report = BedrockHistoryAuditReport {
            audits: vec![empty_history("us-east-2")],
            organization_events: Vec::new(),
            informational: vec![
                "CloudTrail history range requested: 1796688000.000 through 1796774400.000 Unix seconds UTC".to_owned(),
            ],
            lookup_count: 0,
        };
        let range = super::bedrock_history_checks(&report)
            .into_iter()
            .find(|check| check.label == "Bedrock CloudTrail history range")
            .expect("doctor reports the actual range");
        assert_eq!(range.status, Status::Info);
        assert!(range.note.contains("1796688000.000"));
        assert!(range.note.contains("1796774400.000"));
    }
}
