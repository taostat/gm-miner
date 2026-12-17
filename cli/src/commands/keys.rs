//! `gmcli set-api-keys` — persist provider API keys.

use anyhow::{bail, Context as _, Result};

use gm_miner_cli::{
    config::{self, ProviderKeys},
    network::Network,
};

#[derive(clap::Args)]
pub(crate) struct SetApiKeysArgs {
    /// Anthropic API key (sk-ant-...).
    #[arg(long)]
    anthropic: Option<String>,

    /// Anthropic transport selector: direct, bedrock, or foundry.
    /// Foundry uses the ARM-verified model binding; cloud operations also require
    /// the registry capability `upstream-model-echo`. Bedrock uses the approved
    /// Mantle image and the network's registry-authorized model bindings.
    #[arg(long)]
    anthropic_upstream: Option<String>,

    /// AWS Bedrock region for `ANTHROPIC_UPSTREAM=bedrock`.
    #[arg(long)]
    bedrock_region: Option<String>,

    /// AWS Bedrock API key for `ANTHROPIC_UPSTREAM=bedrock`.
    #[arg(long)]
    bedrock_api_key: Option<String>,

    /// AWS IAM user access key ID for Bedrock runtime verification and serving.
    #[arg(long)]
    bedrock_runtime_access_key_id: Option<String>,

    /// AWS IAM user secret access key for Bedrock runtime verification and serving.
    /// The value is stored locally and never printed by gmcli.
    #[arg(long)]
    bedrock_runtime_secret_access_key: Option<String>,

    /// Microsoft Foundry (Claude on Azure) settings.
    #[command(flatten)]
    foundry: FoundryArgs,

    /// `OpenAI` API key (sk-...).
    #[arg(long)]
    openai: Option<String>,

    /// `OpenAI` transport selector: direct or azure. Azure uses the
    /// ARM-verified model binding; offers still require feature admission.
    #[arg(long)]
    openai_upstream: Option<String>,

    /// Azure `OpenAI` HTTPS endpoint URL for `OPENAI_UPSTREAM=azure`.
    #[arg(long)]
    azure_openai_endpoint: Option<String>,

    /// Azure `OpenAI` API key for `OPENAI_UPSTREAM=azure`.
    #[arg(long)]
    azure_openai_api_key: Option<String>,

    /// Azure tenant ID for ARM verification when `OPENAI_UPSTREAM=azure`.
    #[arg(long)]
    azure_tenant_id: Option<String>,

    /// Azure subscription ID for ARM verification when `OPENAI_UPSTREAM=azure`.
    #[arg(long)]
    azure_subscription_id: Option<String>,

    /// Azure resource group for ARM verification when `OPENAI_UPSTREAM=azure`.
    #[arg(long)]
    azure_resource_group: Option<String>,

    /// Azure client ID for ARM verification when `OPENAI_UPSTREAM=azure`.
    #[arg(long)]
    azure_client_id: Option<String>,

    /// Azure client secret for ARM verification when `OPENAI_UPSTREAM=azure`.
    #[arg(long)]
    azure_client_secret: Option<String>,

    /// Google API key.
    #[arg(long)]
    google: Option<String>,

    /// Chutes API key (cpk_...).
    #[arg(long)]
    chutes: Option<String>,

    /// Z.ai API key.
    #[arg(long)]
    zai: Option<String>,

    /// Moonshot API key.
    #[arg(long)]
    moonshot: Option<String>,

    /// `DeepInfra` API key.
    #[arg(long)]
    deepinfra: Option<String>,

    /// `KubeTEE` API key.
    #[arg(long)]
    kubetee: Option<String>,

    /// Engy API key.
    #[arg(long)]
    engy: Option<String>,

    /// Moonmath ZRO API key (sk-...).
    #[arg(long)]
    moonmath: Option<String>,

    /// NEAR AI Cloud API key.
    #[arg(long)]
    near: Option<String>,

    /// Redpill API key.
    #[arg(long)]
    redpill: Option<String>,
}

impl SetApiKeysArgs {
    pub(crate) fn run(self, network: Option<Network>) -> Result<()> {
        let mut update = ProviderKeys {
            anthropic: self.anthropic,
            anthropic_upstream: self.anthropic_upstream,
            bedrock_region: self.bedrock_region,
            bedrock_api_key: self.bedrock_api_key,
            bedrock_runtime_access_key_id: self.bedrock_runtime_access_key_id,
            bedrock_runtime_secret_access_key: self.bedrock_runtime_secret_access_key,
            openai: self.openai,
            openai_upstream: self.openai_upstream,
            azure_openai_endpoint: self.azure_openai_endpoint,
            azure_openai_api_key: self.azure_openai_api_key,
            azure_tenant_id: self.azure_tenant_id,
            azure_subscription_id: self.azure_subscription_id,
            azure_resource_group: self.azure_resource_group,
            azure_client_id: self.azure_client_id,
            azure_client_secret: self.azure_client_secret,
            google: self.google,
            chutes: self.chutes,
            zai: self.zai,
            moonshot: self.moonshot,
            deepinfra: self.deepinfra,
            kubetee: self.kubetee,
            engy: self.engy,
            moonmath: self.moonmath,
            near: self.near,
            redpill: self.redpill,
            ..ProviderKeys::default()
        };
        self.foundry.merge_into(&mut update);
        cmd_set_api_keys(network, update)
    }
}

/// Validate a key value passed to `set-api-keys`: reject empty / whitespace-only
/// strings with an actionable error rather than silently storing them.
fn validate_key(name: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        bail!("empty value for --{name}; either omit the flag or pass a non-empty key");
    }
    Ok(())
}

fn validate_selector(name: &str, value: &str, allowed: &[&str]) -> Result<()> {
    validate_key(name, value)?;
    if !allowed.contains(&value) {
        bail!(
            "invalid value for --{name}: {value}; expected one of {}",
            allowed.join(", ")
        );
    }
    Ok(())
}

/// The `ANTHROPIC_UPSTREAM=foundry` transport flag group: the Claude-on-Azure
/// data-plane endpoint and key, plus the read-only Entra service principal
/// `attestd` uses to verify the Foundry account carries no owner-capture
/// controls and verifies catalog-named deployment identities through ARM.
#[derive(Debug, Default, clap::Args)]
pub(crate) struct FoundryArgs {
    /// Microsoft Foundry transport endpoint for `ANTHROPIC_UPSTREAM=foundry`
    /// (`https://<resource>.services.ai.azure.com`).
    #[arg(long = "azure-foundry-endpoint")]
    pub(crate) endpoint: Option<String>,

    /// Microsoft Foundry API key for transport validation.
    #[arg(long = "azure-foundry-api-key")]
    pub(crate) api_key: Option<String>,

    /// Azure tenant ID for Foundry ARM verification.
    #[arg(long = "azure-foundry-tenant-id")]
    pub(crate) tenant_id: Option<String>,

    /// Azure subscription ID for Foundry ARM verification.
    #[arg(long = "azure-foundry-subscription-id")]
    pub(crate) subscription_id: Option<String>,

    /// Azure resource group for Foundry ARM verification.
    #[arg(long = "azure-foundry-resource-group")]
    pub(crate) resource_group: Option<String>,

    /// Azure client ID for Foundry ARM verification.
    #[arg(long = "azure-foundry-client-id")]
    pub(crate) client_id: Option<String>,

    /// Azure client secret for Foundry ARM verification.
    #[arg(long = "azure-foundry-client-secret")]
    pub(crate) client_secret: Option<String>,
}

impl FoundryArgs {
    fn merge_into(self, keys: &mut ProviderKeys) {
        if let Some(v) = self.endpoint {
            keys.azure_foundry_endpoint = Some(v);
        }
        if let Some(v) = self.api_key {
            keys.azure_foundry_api_key = Some(v);
        }
        if let Some(v) = self.tenant_id {
            keys.azure_foundry_tenant_id = Some(v);
        }
        if let Some(v) = self.subscription_id {
            keys.azure_foundry_subscription_id = Some(v);
        }
        if let Some(v) = self.resource_group {
            keys.azure_foundry_resource_group = Some(v);
        }
        if let Some(v) = self.client_id {
            keys.azure_foundry_client_id = Some(v);
        }
        if let Some(v) = self.client_secret {
            keys.azure_foundry_client_secret = Some(v);
        }
    }
}

/// True when any field in a settings group carries a value.
fn any_set(fields: &[Option<&String>]) -> bool {
    fields.iter().any(Option::is_some)
}

/// The `name: state` lines the summary prints, one per settings group that
/// `set-api-keys` persists.
///
/// Every group this command can write appears here, so nothing is saved without
/// being acknowledged. A group counts as configured when *any* of its fields is
/// set — a partial group (`--bedrock-region` with no key yet) is reported, not
/// silently swallowed. Selectors print their value (they are not secrets); keys
/// only ever print `set`.
fn summary_lines(keys: &ProviderKeys) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut group = |name: &str, fields: &[Option<&String>]| {
        if any_set(fields) {
            lines.push(format!("  {name}: set"));
        }
    };

    group("anthropic", &[keys.anthropic.as_ref()]);
    group(
        "bedrock",
        &[keys.bedrock_region.as_ref(), keys.bedrock_api_key.as_ref()],
    );
    group(
        "bedrock-runtime",
        &[
            keys.bedrock_runtime_access_key_id.as_ref(),
            keys.bedrock_runtime_secret_access_key.as_ref(),
        ],
    );
    group(
        "azure-foundry",
        &[
            keys.azure_foundry_endpoint.as_ref(),
            keys.azure_foundry_api_key.as_ref(),
            keys.azure_foundry_tenant_id.as_ref(),
            keys.azure_foundry_subscription_id.as_ref(),
            keys.azure_foundry_resource_group.as_ref(),
            keys.azure_foundry_client_id.as_ref(),
            keys.azure_foundry_client_secret.as_ref(),
        ],
    );
    group("openai", &[keys.openai.as_ref()]);
    group(
        "azure-openai",
        &[
            keys.azure_openai_endpoint.as_ref(),
            keys.azure_openai_api_key.as_ref(),
            keys.azure_tenant_id.as_ref(),
            keys.azure_subscription_id.as_ref(),
            keys.azure_resource_group.as_ref(),
            keys.azure_client_id.as_ref(),
            keys.azure_client_secret.as_ref(),
        ],
    );
    group("google", &[keys.google.as_ref()]);
    group("chutes", &[keys.chutes.as_ref()]);
    group("zai", &[keys.zai.as_ref()]);
    group("moonshot", &[keys.moonshot.as_ref()]);
    group("deepinfra", &[keys.deepinfra.as_ref()]);
    group("kubetee", &[keys.kubetee.as_ref()]);
    group("engy", &[keys.engy.as_ref()]);
    group("moonmath", &[keys.moonmath.as_ref()]);
    group("near", &[keys.near.as_ref()]);
    group("redpill", &[keys.redpill.as_ref()]);

    for (name, selector) in [
        ("anthropic-upstream", keys.anthropic_upstream.as_ref()),
        ("openai-upstream", keys.openai_upstream.as_ref()),
    ] {
        if let Some(value) = selector {
            lines.push(format!("  {name}: {value}"));
        }
    }
    lines
}

pub(crate) fn cmd_set_api_keys(
    explicit_network: Option<Network>,
    update: ProviderKeys,
) -> Result<()> {
    validate_update(&update)?;
    // Re-read and merge under the lock so a concurrent deploy save is not lost.
    let lines = config::with_config_lock(|| {
        let mut cfg = config::load().context("load gmcli config")?;
        if let Some(network) = explicit_network {
            cfg.set_network(network);
        }
        let keys = cfg.provider_keys.get_or_insert_with(ProviderKeys::default);
        merge_update(keys, update);
        let lines = summary_lines(keys);
        config::save(&cfg).context("save config")?;
        Ok(lines)
    })?;
    if lines.is_empty() {
        println!("No keys stored (pass a provider key to set one).");
    } else {
        println!("Provider keys updated.");
        for line in &lines {
            println!("{line}");
        }
        println!("\nNext: gmcli doctor, then gmcli deploy");
    }
    Ok(())
}

fn validate_update(keys: &ProviderKeys) -> Result<()> {
    for (name, value) in [
        (
            "azure-foundry-endpoint",
            keys.azure_foundry_endpoint.as_deref(),
        ),
        (
            "azure-foundry-api-key",
            keys.azure_foundry_api_key.as_deref(),
        ),
        (
            "azure-foundry-tenant-id",
            keys.azure_foundry_tenant_id.as_deref(),
        ),
        (
            "azure-foundry-subscription-id",
            keys.azure_foundry_subscription_id.as_deref(),
        ),
        (
            "azure-foundry-resource-group",
            keys.azure_foundry_resource_group.as_deref(),
        ),
        (
            "azure-foundry-client-id",
            keys.azure_foundry_client_id.as_deref(),
        ),
        (
            "azure-foundry-client-secret",
            keys.azure_foundry_client_secret.as_deref(),
        ),
        ("anthropic", keys.anthropic.as_deref()),
        ("bedrock-region", keys.bedrock_region.as_deref()),
        ("bedrock-api-key", keys.bedrock_api_key.as_deref()),
        (
            "bedrock-runtime-access-key-id",
            keys.bedrock_runtime_access_key_id.as_deref(),
        ),
        (
            "bedrock-runtime-secret-access-key",
            keys.bedrock_runtime_secret_access_key.as_deref(),
        ),
        ("openai", keys.openai.as_deref()),
        (
            "azure-openai-endpoint",
            keys.azure_openai_endpoint.as_deref(),
        ),
        ("azure-openai-api-key", keys.azure_openai_api_key.as_deref()),
        ("azure-tenant-id", keys.azure_tenant_id.as_deref()),
        (
            "azure-subscription-id",
            keys.azure_subscription_id.as_deref(),
        ),
        ("azure-resource-group", keys.azure_resource_group.as_deref()),
        ("azure-client-id", keys.azure_client_id.as_deref()),
        ("azure-client-secret", keys.azure_client_secret.as_deref()),
        ("google", keys.google.as_deref()),
        ("chutes", keys.chutes.as_deref()),
        ("zai", keys.zai.as_deref()),
        ("moonshot", keys.moonshot.as_deref()),
        ("deepinfra", keys.deepinfra.as_deref()),
        ("kubetee", keys.kubetee.as_deref()),
        ("engy", keys.engy.as_deref()),
        ("moonmath", keys.moonmath.as_deref()),
        ("near", keys.near.as_deref()),
        ("redpill", keys.redpill.as_deref()),
    ] {
        if let Some(value) = value {
            validate_key(name, value)?;
        }
    }
    if let Some(value) = keys.anthropic_upstream.as_deref() {
        validate_selector(
            "anthropic-upstream",
            value,
            &["direct", "bedrock", "foundry"],
        )?;
    }
    if let Some(value) = keys.openai_upstream.as_deref() {
        validate_selector("openai-upstream", value, &["direct", "azure"])?;
    }
    Ok(())
}

fn merge_update(keys: &mut ProviderKeys, update: ProviderKeys) {
    for (target, value) in [
        (&mut keys.anthropic, update.anthropic),
        (&mut keys.anthropic_upstream, update.anthropic_upstream),
        (&mut keys.bedrock_region, update.bedrock_region),
        (&mut keys.bedrock_api_key, update.bedrock_api_key),
        (
            &mut keys.bedrock_runtime_access_key_id,
            update.bedrock_runtime_access_key_id,
        ),
        (
            &mut keys.bedrock_runtime_secret_access_key,
            update.bedrock_runtime_secret_access_key,
        ),
        (&mut keys.openai, update.openai),
        (&mut keys.openai_upstream, update.openai_upstream),
        (
            &mut keys.azure_openai_endpoint,
            update.azure_openai_endpoint,
        ),
        (&mut keys.azure_openai_api_key, update.azure_openai_api_key),
        (&mut keys.azure_tenant_id, update.azure_tenant_id),
        (
            &mut keys.azure_subscription_id,
            update.azure_subscription_id,
        ),
        (&mut keys.azure_resource_group, update.azure_resource_group),
        (&mut keys.azure_client_id, update.azure_client_id),
        (&mut keys.azure_client_secret, update.azure_client_secret),
        (&mut keys.google, update.google),
        (&mut keys.chutes, update.chutes),
        (&mut keys.zai, update.zai),
        (&mut keys.moonshot, update.moonshot),
        (&mut keys.deepinfra, update.deepinfra),
        (&mut keys.kubetee, update.kubetee),
        (&mut keys.engy, update.engy),
        (&mut keys.moonmath, update.moonmath),
        (&mut keys.near, update.near),
        (&mut keys.redpill, update.redpill),
        (
            &mut keys.azure_foundry_endpoint,
            update.azure_foundry_endpoint,
        ),
        (
            &mut keys.azure_foundry_api_key,
            update.azure_foundry_api_key,
        ),
        (
            &mut keys.azure_foundry_tenant_id,
            update.azure_foundry_tenant_id,
        ),
        (
            &mut keys.azure_foundry_subscription_id,
            update.azure_foundry_subscription_id,
        ),
        (
            &mut keys.azure_foundry_resource_group,
            update.azure_foundry_resource_group,
        ),
        (
            &mut keys.azure_foundry_client_id,
            update.azure_foundry_client_id,
        ),
        (
            &mut keys.azure_foundry_client_secret,
            update.azure_foundry_client_secret,
        ),
    ] {
        if value.is_some() {
            *target = value;
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "the clap test fixture must fail hard if its arguments cannot be parsed"
)]
mod tests {
    use super::{merge_update, summary_lines};
    use clap::CommandFactory as _;
    use clap::Parser as _;
    use gm_miner_cli::config::ProviderKeys;

    #[derive(clap::Parser)]
    struct TestSetApiKeys {
        #[command(flatten)]
        args: super::SetApiKeysArgs,
    }

    fn foundry_keys() -> ProviderKeys {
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
    fn foundry_group_is_reported_alongside_previously_stored_keys() {
        let keys = ProviderKeys {
            chutes: Some("cpk-1".to_owned()),
            zai: Some("zai-1".to_owned()),
            ..foundry_keys()
        };

        assert_eq!(
            summary_lines(&keys),
            [
                "  azure-foundry: set",
                "  chutes: set",
                "  zai: set",
                "  anthropic-upstream: foundry",
            ]
        );
    }

    #[test]
    fn foundry_group_is_reported_when_only_one_field_is_set() {
        let mut keys = foundry_keys();
        keys.anthropic_upstream = None;
        keys.azure_foundry_endpoint = None;
        keys.azure_foundry_api_key = None;
        keys.azure_foundry_tenant_id = None;
        keys.azure_foundry_subscription_id = None;
        keys.azure_foundry_resource_group = None;
        keys.azure_foundry_client_id = None;

        assert_eq!(summary_lines(&keys), ["  azure-foundry: set"]);
    }

    #[test]
    fn bedrock_region_alone_is_reported() {
        // The region is persisted, so the summary must acknowledge it rather
        // than claim nothing was stored.
        let keys = ProviderKeys {
            bedrock_region: Some("us-west-2".to_owned()),
            ..ProviderKeys::default()
        };

        assert_eq!(summary_lines(&keys), ["  bedrock: set"]);
    }

    #[test]
    fn bedrock_runtime_credentials_are_merged_and_redacted() {
        let access_key_id = "AKIA_RUNTIME_ACCESS_ID";
        let secret_access_key = "runtime-secret-never-print";
        let mut keys = ProviderKeys::default();
        merge_update(
            &mut keys,
            ProviderKeys {
                bedrock_runtime_access_key_id: Some(access_key_id.to_owned()),
                bedrock_runtime_secret_access_key: Some(secret_access_key.to_owned()),
                ..ProviderKeys::default()
            },
        );

        assert_eq!(
            keys.bedrock_runtime_access_key_id.as_deref(),
            Some(access_key_id)
        );
        assert_eq!(
            keys.bedrock_runtime_secret_access_key.as_deref(),
            Some(secret_access_key)
        );
        let output = summary_lines(&keys).join("\n");
        assert!(output.contains("bedrock-runtime: set"));
        assert!(!output.contains(access_key_id));
        assert!(!output.contains(secret_access_key));
    }

    #[test]
    fn bedrock_runtime_flags_parse_and_keep_the_secret_out_of_help_output() {
        let parsed = TestSetApiKeys::try_parse_from([
            "gmcli",
            "--bedrock-runtime-access-key-id",
            "AKIAEXAMPLE",
            "--bedrock-runtime-secret-access-key",
            "runtime-secret-never-print",
        ])
        .expect("both Bedrock runtime flags parse");

        assert_eq!(
            parsed.args.bedrock_runtime_access_key_id.as_deref(),
            Some("AKIAEXAMPLE")
        );
        assert_eq!(
            parsed.args.bedrock_runtime_secret_access_key.as_deref(),
            Some("runtime-secret-never-print")
        );
        let help = TestSetApiKeys::command().render_long_help().to_string();
        assert!(help.contains("--bedrock-runtime-secret-access-key"));
        assert!(!help.contains("runtime-secret-never-print"));
    }

    #[test]
    fn azure_openai_group_is_reported_from_any_field() {
        let keys = ProviderKeys {
            openai_upstream: Some("azure".to_owned()),
            azure_tenant_id: Some("tenant".to_owned()),
            ..ProviderKeys::default()
        };

        assert_eq!(
            summary_lines(&keys),
            ["  azure-openai: set", "  openai-upstream: azure"]
        );
    }

    #[test]
    fn nothing_set_reports_no_lines() {
        assert_eq!(
            summary_lines(&ProviderKeys::default()),
            [] as [std::string::String; 0]
        );
    }
}
