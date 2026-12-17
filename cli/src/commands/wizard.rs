//! `gmcli init` — guided onboarding through the full miner lifecycle.
//!
//! A pure orchestrator over the existing `cmd_*` handlers: it walks the
//! lifecycle steps in dependency order, each gated on a `[Y/n/skip]` prompt and
//! detect-and-skipped when already done.

use std::io::IsTerminal as _;

use anyhow::Result;

use gm_miner_cli::{
    client::{RegistryClient, PAYOUT_ADDRESS_BAD_SIGNATURE_CODE, PAYOUT_ADDRESS_ERROR_CODE_PREFIX},
    config::{Config, ProviderKeys},
    network::Network,
    notifications::{
        channel::{self, ChannelState},
        escape_controls,
    },
    pricing::{format_discount_pct, parse_discount_pct},
    wizard::{ask_step, prompt_hidden, prompt_line, StepChoice},
};

use crate::commands::deploy::{
    cmd_deploy_subcommand, default_deploy_flags, deploy_args_from_flags, WorkerRegistration,
};
use crate::commands::hotkey::cmd_register_hotkey;
use crate::commands::keys::cmd_set_api_keys;
use crate::commands::payout_address::{
    cmd_payout_address_set, interactive_terminal, lookup_optional_status, PayoutAddressLookup,
    SetOutcome,
};
use crate::commands::persist::{cmd_login, ensure_fresh_token, load_config};
use crate::commands::products::{cmd_declare_products, DeclareOutcome};

const PAYOUT_CONFIRM_COMMAND: &str = "gmcli payout-address confirm <signature>";

/// What a wizard step actually left behind.
///
/// The distinction that matters is `Done` vs `Outstanding`: a step can be
/// skipped, declined, or short of the input it needs, and in every one of
/// those cases onboarding is not finished. Collapsing them into "carry on"
/// is what let `cmd_init` print its success banner after a step that did
/// nothing — so the outcome carries the command that would finish the step,
/// and [`closing_lines`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StepOutcome {
    /// Ran to completion, or was already satisfied before the wizard started.
    Done,
    /// Did not happen. Carries the command that finishes it later.
    Outstanding(String),
    /// The miner answered `n`: stop the wizard here.
    Stop,
}

/// Whether the wizard should keep going (`Continue`) or stop here (`Stop`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WizardFlow {
    Continue,
    Stop,
}

/// Drive a wizard step from a `[Y/n/skip]` prompt: on `Run` evaluate `$body`
/// (which may `.await`); on `Skip` record the command as outstanding; on
/// `Stop` stop the wizard. Collapses the identical three-arm match every step
/// would otherwise repeat. `$body` is `Result<_>` — the `?` propagates a step
/// failure.
macro_rules! run_wizard_step {
    ($title:expr, $command:expr, $assume_yes:expr, $body:expr) => {{
        let command = $command;
        match ask_step($title, command, $assume_yes)? {
            StepChoice::Run => {
                $body?;
                Ok(StepOutcome::Done)
            }
            StepChoice::Skip => Ok(StepOutcome::Outstanding(command.to_string())),
            StepChoice::Stop => Ok(StepOutcome::Stop),
        }
    }};
}

/// Fold one step's outcome into the run's outstanding list, and say whether
/// the wizard should carry on.
fn record(outcome: StepOutcome, outstanding: &mut Vec<String>) -> WizardFlow {
    match outcome {
        StepOutcome::Done => WizardFlow::Continue,
        StepOutcome::Outstanding(command) => {
            outstanding.push(command);
            WizardFlow::Continue
        }
        StepOutcome::Stop => WizardFlow::Stop,
    }
}

/// The wizard's closing summary.
///
/// "All set" is claimed only when every step actually ran. A banner that
/// contradicts what just happened survived three fixes on this branch aimed at
/// the *message*, so the decision now depends on what the steps returned, and
/// lives in a pure function that can be asserted on without the wizard's IO.
///
/// `stopped` means the miner answered `n` partway: the steps after that point
/// were never attempted, so the list is partial and the copy must not imply
/// otherwise.
fn closing_lines(outstanding: &[String], stopped: bool) -> Vec<String> {
    let mut lines = vec![String::new()];
    if stopped {
        lines.push("Stopped — the remaining steps were not attempted.".to_owned());
        if !outstanding.is_empty() {
            lines.push("Outstanding from the steps you did reach:".to_owned());
            lines.extend(outstanding.iter().map(|command| format!("  $ {command}")));
        }
        lines.push("Re-run `gmcli init` to pick up where you left off.".to_owned());
        return lines;
    }
    if outstanding.is_empty() {
        lines.push("All set. Check your miner anytime:".to_owned());
        lines.push("  $ gmcli status     # registration + product table".to_owned());
        lines.push("  $ gmcli earnings   # on-chain emission".to_owned());
        return lines;
    }
    lines.push(format!(
        "Not finished — {} step(s) still to do:",
        outstanding.len()
    ));
    lines.extend(outstanding.iter().map(|command| format!("  $ {command}")));
    lines.push(String::new());
    lines.push("Run those when you are ready, or `gmcli init` again to be walked".to_owned());
    lines.push("through them. `gmcli status` shows what the registry has now.".to_owned());
    lines
}

/// Whether the active network has a usable (non-expired) login token. A valid
/// token both lets the login step skip itself and proves the hotkey is already
/// registered on-chain (the auth-gateway only mints one for a registered
/// Owner), so the register step can skip too.
pub(crate) fn has_valid_login(cfg: &Config) -> bool {
    cfg.active_tokens()
        .is_some_and(|t| t.access_token.is_some() && !t.is_expired_or_near())
}

/// Whether the register-hotkey step is already satisfied: a hotkey is recorded
/// locally, or a valid login proves on-chain registration.
pub(crate) fn hotkey_step_done(cfg: &Config) -> bool {
    cfg.registered_hotkey().is_some() || has_valid_login(cfg)
}

/// Whether the active network has a *registered* worker — one the registry
/// assigned a `worker_id`. A provisional stub (empty `worker_id`, written
/// before registration by a deploy that then failed) does not count: its CVM
/// may never have come up, so the wizard must still offer the deploy step.
pub(crate) fn has_deployed_worker(cfg: &Config) -> bool {
    cfg.active_network_entry()
        .is_some_and(|e| e.workers.iter().any(|w| !w.worker_id.is_empty()))
}

/// Whether any provider key is already set.
pub(crate) fn provider_keys_done(cfg: &Config) -> bool {
    cfg.provider_keys
        .as_ref()
        .is_some_and(ProviderKeys::any_set)
}

/// `gmcli init` — guided onboarding through the full miner lifecycle.
///
/// Walks the steps in dependency order (register-hotkey precedes login because
/// the auth-gateway only mints a token for an on-chain-registered Owner), each
/// gated on a `[Y/n/skip]` prompt and detect-and-skipped when already done.
/// Config is reloaded between steps because each underlying command persists to
/// disk; the wizard is a pure orchestrator over the existing `cmd_*` functions.
pub(crate) async fn cmd_init(
    explicit_network: Option<Network>,
    api_url: Option<String>,
    assume_yes: bool,
) -> Result<()> {
    let cfg = load_config(explicit_network, api_url.clone())?;
    let network = cfg.resolved_network();
    println!(
        "gmcli init — onboarding for {network} (netuid {})",
        network.netuid()
    );
    if assume_yes {
        println!(
            "Running non-interactively (--yes): steps run when already configured, else skip."
        );
    } else {
        println!("Each step shows its command and asks before running. Press Enter to run, `n` to stop, `skip` to skip.");
    }

    let (outstanding, stopped) = run_steps(explicit_network, api_url, cfg, assume_yes).await?;
    for line in closing_lines(&outstanding, stopped) {
        println!("{line}");
    }
    Ok(())
}

/// Run the onboarding steps in dependency order, collecting the commands that
/// would finish whatever did not happen.
///
/// Returns that list plus whether the miner stopped partway. Config is
/// reloaded between steps because each underlying command persists to disk.
///
/// Provider keys precede deploy: `cmd_deploy` refuses to start without at
/// least one key (it bakes them into the CVM env), so the wizard must collect
/// them first or the deploy step would fail before doing anything.
async fn run_steps(
    explicit_network: Option<Network>,
    api_url: Option<String>,
    cfg: Config,
    assume_yes: bool,
) -> Result<(Vec<String>, bool)> {
    let mut outstanding = Vec::new();

    if record(
        wizard_register_hotkey(&cfg, assume_yes).await?,
        &mut outstanding,
    ) == WizardFlow::Stop
    {
        return Ok((outstanding, true));
    }
    let login = wizard_login(explicit_network, api_url.clone(), assume_yes).await?;
    if record(login, &mut outstanding) == WizardFlow::Stop {
        return Ok((outstanding, true));
    }

    let cfg = load_config(explicit_network, api_url.clone())?;
    let keys = wizard_provider_keys(explicit_network, &cfg, assume_yes)?;
    if record(keys, &mut outstanding) == WizardFlow::Stop {
        return Ok((outstanding, true));
    }

    let cfg = load_config(explicit_network, api_url.clone())?;
    if record(wizard_deploy(cfg, assume_yes).await?, &mut outstanding) == WizardFlow::Stop {
        return Ok((outstanding, true));
    }

    let cfg = load_config(explicit_network, api_url.clone())?;
    let declare = wizard_declare_products(cfg, assume_yes).await?;
    if record(declare, &mut outstanding) == WizardFlow::Stop {
        return Ok((outstanding, true));
    }

    let cfg = load_config(explicit_network, api_url.clone())?;
    if record(
        wizard_payout_address(cfg, assume_yes).await?,
        &mut outstanding,
    ) == WizardFlow::Stop
    {
        return Ok((outstanding, true));
    }

    let cfg = load_config(explicit_network, api_url)?;
    let notifications = wizard_notifications(cfg, assume_yes).await?;
    if record(notifications, &mut outstanding) == WizardFlow::Stop {
        return Ok((outstanding, true));
    }

    Ok((outstanding, false))
}

/// Wizard step 1: register the serving hotkey.
///
/// Skipped when a hotkey is already recorded locally or a valid login token
/// exists (the token proves on-chain registration). Otherwise the miner is
/// asked whether they already registered a hotkey elsewhere:
/// - Yes → prompt for their ss58; use the bring-your-own path.
/// - No  → prompt for wallet/hotkey name; use the assisted path.
async fn wizard_register_hotkey(cfg: &Config, assume_yes: bool) -> Result<StepOutcome> {
    let title = "Step 1/7 · register hotkey";
    if hotkey_step_done(cfg) {
        let detail = cfg.registered_hotkey().map_or_else(
            || "logged in (hotkey already registered)".to_owned(),
            |record| format!("hotkey {} recorded", record.ss58),
        );
        gm_miner_cli::wizard::already_done(title, &detail);
        return Ok(StepOutcome::Done);
    }

    let network = cfg.resolved_network();
    if registered_elsewhere(network, assume_yes)? {
        // Miner has a hotkey registered elsewhere — collect the ss58 and record it.
        let Some(ss58) = prompt_byo_ss58(assume_yes)? else {
            println!("  Run `gmcli register-hotkey --hotkey-ss58 <addr>` when ready.");
            return Ok(StepOutcome::Outstanding(
                "gmcli register-hotkey --hotkey-ss58 <addr>".to_owned(),
            ));
        };
        let command = describe_register_command(Some(&ss58), None, None);
        return run_wizard_step!(
            title,
            &command,
            assume_yes,
            cmd_register_hotkey(cfg, Some(ss58), None, None, assume_yes).await
        );
    }

    // No recorded hotkey and nothing to go on non-interactively — register
    // needs the operator's wallet/hotkey, which only a prompt supplies.
    let Some((wallet, hotkey)) = prompt_fresh_inputs(assume_yes)? else {
        gm_miner_cli::wizard::already_done(
            title,
            "skipped (no input) — run `gmcli register-hotkey` when ready",
        );
        return Ok(StepOutcome::Outstanding("gmcli register-hotkey".to_owned()));
    };
    let command = describe_register_command(None, Some(&wallet), Some(&hotkey));
    run_wizard_step!(
        title,
        &command,
        assume_yes,
        cmd_register_hotkey(cfg, None, Some(wallet), Some(hotkey), assume_yes).await
    )
}

/// Ask whether the miner already has a hotkey registered on `network`.
/// `assume_yes` and a non-TTY answer "no" so a scripted `init` falls through
/// to the register step (which then skips when it has no inputs).
fn registered_elsewhere(network: Network, assume_yes: bool) -> Result<bool> {
    gm_miner_cli::dependency::confirm(
        &format!(
            "Already registered a hotkey on subnet {} — via btcli, another machine, \
             or a Bittensor wallet app?",
            network.netuid()
        ),
        false,
        assume_yes,
    )
}

/// Prompt for the ss58 of a hotkey the miner registered elsewhere.
/// Returns `None` in non-interactive mode or when the miner leaves it blank.
fn prompt_byo_ss58(assume_yes: bool) -> Result<Option<String>> {
    prompt_line("ss58 address of your registered hotkey:", assume_yes)
}

/// Prompt for a wallet name and optional hotkey name for the assisted flow.
/// Returns `None` in non-interactive mode or when the wallet name is blank.
/// The hotkey defaults to `"default"` when left blank.
fn prompt_fresh_inputs(assume_yes: bool) -> Result<Option<(String, String)>> {
    let Some(wallet) = prompt_line("btcli wallet (coldkey) name:", assume_yes)? else {
        return Ok(None);
    };
    let hotkey = prompt_line(
        &format!("btcli hotkey name (blank for \"{DEFAULT_HOTKEY_NAME}\"):"),
        assume_yes,
    )?;
    Ok(Some((wallet, hotkey_or_default(hotkey))))
}

/// btcli's own name for a hotkey created without `--wallet.hotkey`.
const DEFAULT_HOTKEY_NAME: &str = "default";

/// A blank hotkey answer means btcli's default hotkey, as the prompt says.
fn hotkey_or_default(answer: Option<String>) -> String {
    answer.unwrap_or_else(|| DEFAULT_HOTKEY_NAME.to_owned())
}

/// Render the `register-hotkey` command the wizard will run, for display.
fn describe_register_command(
    ss58: Option<&str>,
    wallet: Option<&str>,
    hotkey: Option<&str>,
) -> String {
    if let Some(ss58) = ss58 {
        return format!("gmcli register-hotkey --hotkey-ss58 {ss58}");
    }
    let wallet = wallet.unwrap_or("<wallet>");
    let hotkey = hotkey.unwrap_or("<hotkey>");
    format!("gmcli register-hotkey --wallet {wallet} --hotkey {hotkey}")
}

/// Wizard step 2: log in. Skipped when a non-expired token already exists.
async fn wizard_login(
    explicit_network: Option<Network>,
    api_url: Option<String>,
    assume_yes: bool,
) -> Result<StepOutcome> {
    let title = "Step 2/7 · login";
    let cfg = load_config(explicit_network, api_url.clone())?;
    if has_valid_login(&cfg) {
        gm_miner_cli::wizard::already_done(title, "a valid login token is stored");
        return Ok(StepOutcome::Done);
    }
    // Login is a browser device-code flow — it cannot run unattended, so a
    // non-interactive run skips it with guidance rather than hanging.
    if assume_yes {
        gm_miner_cli::wizard::already_done(title, "skipped — run `gmcli login` interactively");
        return Ok(StepOutcome::Outstanding("gmcli login".to_owned()));
    }
    run_wizard_step!(
        title,
        "gmcli login",
        assume_yes,
        cmd_login(explicit_network, api_url, true).await
    )
}

/// Wizard step 4: deploy worker #1. This step is worker #1 onboarding only —
/// `gmcli deploy` registers `WorkerRegistration::First`. A miner who already
/// has a registered worker has finished onboarding, so the step is skipped
/// with a pointer to `gmcli worker add` (the correct command for more
/// capacity); the wizard never re-runs `deploy` over a registered worker #1,
/// which would replace its registry endpoint.
async fn wizard_deploy(cfg: Config, assume_yes: bool) -> Result<StepOutcome> {
    let title = "Step 4/7 · deploy worker";
    if has_deployed_worker(&cfg) {
        gm_miner_cli::wizard::already_done(
            title,
            "worker #1 is already deployed (add more with `gmcli worker add`)",
        );
        return Ok(StepOutcome::Done);
    }
    // `cmd_deploy` refuses without a provider key (it bakes them into the CVM
    // env). If the keys step was skipped, a deploy would fail immediately —
    // skip it here with guidance rather than running a doomed command.
    if !provider_keys_done(&cfg) {
        gm_miner_cli::wizard::already_done(
            title,
            "skipped — deploy needs a provider key first (`gmcli set-api-keys`)",
        );
        return Ok(StepOutcome::Outstanding("gmcli deploy".to_owned()));
    }
    let mut flags = default_deploy_flags();
    flags.yes = assume_yes;
    let args = deploy_args_from_flags(flags);
    run_wizard_step!(
        title,
        "gmcli deploy",
        assume_yes,
        cmd_deploy_subcommand(cfg, args, WorkerRegistration::First).await
    )
}

/// Wizard step 3: set provider keys. Skipped when any key is already set.
fn wizard_provider_keys(
    explicit_network: Option<Network>,
    cfg: &Config,
    assume_yes: bool,
) -> Result<StepOutcome> {
    let title = "Step 3/7 · provider keys";
    if provider_keys_done(cfg) {
        gm_miner_cli::wizard::already_done(title, "provider keys already set");
        return Ok(StepOutcome::Done);
    }
    let keys = prompt_provider_keys(assume_yes)?;
    if !wizard_has_provider_key(&keys) {
        println!("  No keys entered — skipping. Set them later with `gmcli set-api-keys`.");
        return Ok(StepOutcome::Outstanding("gmcli set-api-keys".to_owned()));
    }
    let command = describe_keys_command(&keys);
    run_wizard_step!(
        title,
        &command,
        assume_yes,
        cmd_set_api_keys(explicit_network, keys)
    )
}

fn wizard_has_provider_key(keys: &ProviderKeys) -> bool {
    keys.anthropic.is_some()
        || keys.bedrock_api_key.is_some()
        || keys.azure_foundry_api_key.is_some()
        || keys.openai.is_some()
        || keys.azure_openai_api_key.is_some()
        || keys.google.is_some()
        || keys.chutes.is_some()
        || keys.zai.is_some()
        || keys.moonshot.is_some()
        || keys.deepinfra.is_some()
        || keys.kubetee.is_some()
        || keys.engy.is_some()
        || keys.moonmath.is_some()
        || keys.near.is_some()
        || keys.redpill.is_some()
}

/// Prompt for each provider key in turn (blank to skip a provider).
fn prompt_provider_keys(assume_yes: bool) -> Result<ProviderKeys> {
    Ok(ProviderKeys {
        anthropic: prompt_line("Anthropic API key (blank to skip):", assume_yes)?,
        anthropic_upstream: None,
        bedrock_region: None,
        bedrock_api_key: None,
        bedrock_runtime_access_key_id: None,
        bedrock_runtime_secret_access_key: None,
        azure_foundry_endpoint: None,
        azure_foundry_api_key: None,
        azure_foundry_tenant_id: None,
        azure_foundry_subscription_id: None,
        azure_foundry_resource_group: None,
        azure_foundry_client_id: None,
        azure_foundry_client_secret: None,
        openai: prompt_line("OpenAI API key (blank to skip):", assume_yes)?,
        openai_upstream: None,
        azure_openai_endpoint: None,
        azure_openai_api_key: None,
        azure_tenant_id: None,
        azure_subscription_id: None,
        azure_resource_group: None,
        azure_client_id: None,
        azure_client_secret: None,
        google: prompt_line("Google API key (blank to skip):", assume_yes)?,
        chutes: prompt_line("Chutes API key (blank to skip):", assume_yes)?,
        zai: prompt_line("Z.ai API key (blank to skip):", assume_yes)?,
        moonshot: prompt_line("Moonshot API key (blank to skip):", assume_yes)?,
        deepinfra: prompt_line("DeepInfra API key (blank to skip):", assume_yes)?,
        kubetee: prompt_line("KubeTEE API key (blank to skip):", assume_yes)?,
        engy: prompt_line("Engy API key (blank to skip):", assume_yes)?,
        moonmath: prompt_line("Moonmath ZRO API key (blank to skip):", assume_yes)?,
        near: prompt_line("NEAR AI Cloud API key (blank to skip):", assume_yes)?,
        redpill: prompt_line("Redpill API key (blank to skip):", assume_yes)?,
    })
}

/// Render the `set-api-keys` command for display, naming only the providers
/// the miner supplied (never echoing the secret values).
fn describe_keys_command(keys: &ProviderKeys) -> String {
    let mut cmd = String::from("gmcli set-api-keys");
    if keys.anthropic.is_some() {
        cmd.push_str(" --anthropic <key>");
    }
    if keys.anthropic_upstream.as_deref() == Some("bedrock") {
        cmd.push_str(" --anthropic-upstream bedrock");
    }
    if keys.bedrock_api_key.is_some() {
        cmd.push_str(" --bedrock-region <region> --bedrock-api-key <key>");
    }
    if keys.openai.is_some() {
        cmd.push_str(" --openai <key>");
    }
    if keys.openai_upstream.as_deref() == Some("azure") {
        cmd.push_str(" --openai-upstream azure");
    }
    if keys.azure_openai_api_key.is_some() {
        cmd.push_str(" --azure-openai-endpoint <url> --azure-openai-api-key <key>");
    }
    if keys.google.is_some() {
        cmd.push_str(" --google <key>");
    }
    if keys.chutes.is_some() {
        cmd.push_str(" --chutes <key>");
    }
    if keys.zai.is_some() {
        cmd.push_str(" --zai <key>");
    }
    if keys.moonshot.is_some() {
        cmd.push_str(" --moonshot <key>");
    }
    if keys.deepinfra.is_some() {
        cmd.push_str(" --deepinfra <key>");
    }
    if keys.kubetee.is_some() {
        cmd.push_str(" --kubetee <key>");
    }
    if keys.engy.is_some() {
        cmd.push_str(" --engy <key>");
    }
    if keys.moonmath.is_some() {
        cmd.push_str(" --moonmath <key>");
    }
    if keys.near.is_some() {
        cmd.push_str(" --near <key>");
    }
    if keys.redpill.is_some() {
        cmd.push_str(" --redpill <key>");
    }
    cmd
}

/// Wizard step 5: declare products across the catalog at one discount.
async fn wizard_declare_products(cfg: Config, assume_yes: bool) -> Result<StepOutcome> {
    let title = "Step 5/7 · declare products";
    let Some(discount_bp) = prompt_discount(assume_yes)? else {
        println!("  No discount entered — skipping. Declare later with `gmcli declare-products --discount-pct <pct>`.");
        return Ok(StepOutcome::Outstanding(
            "gmcli declare-products --discount-pct <pct>".to_owned(),
        ));
    };
    let pct = format_discount_pct(discount_bp);
    let command = format!("gmcli declare-products --discount-pct {pct}");
    // Not `run_wizard_step!`: that macro treats a completed `Run` as `Done`,
    // and this step has a fourth path. The miner can accept the step, read the
    // prices the discount works out to, and then decline the confirmation — at
    // which point nothing was declared, and the run is no more finished than
    // if they had skipped the step outright.
    match ask_step(title, &command, assume_yes)? {
        StepChoice::Run => match declare_all_products(cfg, discount_bp, assume_yes).await? {
            DeclareOutcome::Declared => Ok(StepOutcome::Done),
            DeclareOutcome::Cancelled => Ok(StepOutcome::Outstanding(command)),
        },
        StepChoice::Skip => Ok(StepOutcome::Outstanding(command)),
        StepChoice::Stop => Ok(StepOutcome::Stop),
    }
}

/// Wizard step 6: optionally capture a coldkey-authorised payout address.
/// Skipping (or reaching this step without an interactive address) remains
/// outstanding so the closing summary never claims all setup is complete.
async fn wizard_payout_address(cfg: Config, assume_yes: bool) -> Result<StepOutcome> {
    let title = "Step 6/7 · optional payout address";
    let command = "gmcli payout-address set <0x…>";
    if !has_valid_login(&cfg) {
        println!(
            "  Payout-address status can't be checked until you log in — finish it later with `{command}`."
        );
        return Ok(StepOutcome::Outstanding(command.to_owned()));
    }

    let mut client = gm_miner_cli::client::RegistryClient::new(cfg.clone());
    match lookup_optional_status(&mut client).await {
        PayoutAddressLookup::Unsupported => {
            println!(
                "  This registry does not support payout addresses yet — finish it later with `{command}`."
            );
            return Ok(StepOutcome::Outstanding(command.to_owned()));
        }
        PayoutAddressLookup::Unavailable => {
            println!("  Payout-address status is unavailable — finish it later with `{command}`.");
            return Ok(StepOutcome::Outstanding(command.to_owned()));
        }
        PayoutAddressLookup::Supported(status) if status.current.is_some() => {
            gm_miner_cli::wizard::already_done(title, "a payout address is already configured");
            return Ok(StepOutcome::Done);
        }
        PayoutAddressLookup::Supported(_) => {}
    }

    let choice = ask_step(title, command, assume_yes)?;
    let address = if choice == StepChoice::Run {
        prompt_line("Base USDC payout address (0x…):", assume_yes)?
    } else {
        None
    };
    wizard_payout_address_choice(cfg, command, choice, address).await
}

async fn wizard_payout_address_choice(
    cfg: Config,
    command: &str,
    choice: StepChoice,
    address: Option<String>,
) -> Result<StepOutcome> {
    match choice {
        StepChoice::Run => {
            let Some(address) = address else {
                println!("  No address entered — set it later with `{command}`.");
                return Ok(StepOutcome::Outstanding(command.to_owned()));
            };
            wizard_set_payout_address(cfg, command, &address, interactive_terminal()).await
        }
        StepChoice::Skip => Ok(StepOutcome::Outstanding(command.to_owned())),
        StepChoice::Stop => Ok(StepOutcome::Stop),
    }
}

async fn wizard_set_payout_address(
    cfg: Config,
    command: &str,
    address: &str,
    terminal: bool,
) -> Result<StepOutcome> {
    let Ok(cfg) = ensure_fresh_token(cfg).await else {
        println!("  Payout-address setup is unavailable — finish it later with `{command}`.");
        return Ok(StepOutcome::Outstanding(command.to_owned()));
    };
    let mut client = gm_miner_cli::client::RegistryClient::new(cfg);
    match cmd_payout_address_set(&mut client, address, terminal).await {
        Ok(SetOutcome::Confirmed) => Ok(StepOutcome::Done),
        Ok(SetOutcome::Pending) => Ok(StepOutcome::Outstanding(PAYOUT_CONFIRM_COMMAND.to_owned())),
        Err(error) => {
            let (message, outcome) = payout_setup_failure(&error, command);
            print_indented(&message);
            Ok(outcome)
        }
    }
}

fn payout_setup_failure(error: &anyhow::Error, set_command: &str) -> (String, StepOutcome) {
    let detail = escape_controls(&format!("{error:#}"));
    let bad_signature_marker =
        format!("{PAYOUT_ADDRESS_ERROR_CODE_PREFIX}{PAYOUT_ADDRESS_BAD_SIGNATURE_CODE}");
    let challenge_is_usable = error
        .chain()
        .any(|cause| cause.to_string().ends_with(&bad_signature_marker));
    if challenge_is_usable {
        let confirm_command = PAYOUT_CONFIRM_COMMAND;
        (
            format!(
                "Payout-address setup failed: {detail}\n\
                 The challenge remains usable; retry with `{confirm_command}` before it expires."
            ),
            StepOutcome::Outstanding(PAYOUT_CONFIRM_COMMAND.to_owned()),
        )
    } else {
        (
            format!("Payout-address setup failed: {detail}\nFinish it later with `{set_command}`."),
            StepOutcome::Outstanding(set_command.to_owned()),
        )
    }
}

/// Wizard step 7: optionally set a notification channel. The URL is read
/// without echo and is never printed or saved. Skipping, a non-interactive
/// run, or any failure leaves the step outstanding with the command to run.
async fn wizard_notifications(cfg: Config, assume_yes: bool) -> Result<StepOutcome> {
    let title = "Step 7/7 · optional notifications";
    if !has_valid_login(&cfg) {
        return Ok(set_channel_later("Notification setup needs a login"));
    }
    let mut client = RegistryClient::new(cfg);
    match channel::channel_state(&mut client).await {
        Ok(ChannelState::Verified) => {
            gm_miner_cli::wizard::already_done(title, "a verified notification channel is set");
            return Ok(StepOutcome::Done);
        }
        Ok(ChannelState::Absent | ChannelState::Unverified) => {}
        Err(error) => {
            print_indented(&format!(
                "Notification status is unavailable: {}",
                escape_controls(&format!("{error:#}"))
            ));
            return Ok(set_channel_later("Skipped"));
        }
    }
    if assume_yes || !std::io::stdin().is_terminal() {
        println!("\n── {title} ──");
        return Ok(set_channel_later("Skipped (non-interactive)"));
    }
    let choice = ask_step(title, channel::SET_COMMAND, assume_yes)?;
    let destination = if choice == StepChoice::Run {
        prompt_hidden("Apprise URL for notifications (input hidden):", assume_yes)?
    } else {
        None
    };
    wizard_notifications_choice(&mut client, choice, destination, || {
        prompt_hidden(
            "Six-digit code sent to your channel (input hidden):",
            assume_yes,
        )
    })
    .await
}

async fn wizard_notifications_choice(
    client: &mut RegistryClient,
    choice: StepChoice,
    destination: Option<String>,
    read_code: impl FnOnce() -> Result<Option<String>>,
) -> Result<StepOutcome> {
    match choice {
        StepChoice::Run => match destination {
            Some(destination) => wizard_set_notifications(client, destination, read_code).await,
            None => Ok(set_channel_later("No URL entered")),
        },
        StepChoice::Skip => Ok(set_channel_later("Skipped")),
        StepChoice::Stop => Ok(StepOutcome::Stop),
    }
}

fn set_channel_later(reason: &str) -> StepOutcome {
    println!(
        "  {reason} — set a channel later with `{}`.",
        channel::SET_COMMAND
    );
    StepOutcome::Outstanding(channel::SET_COMMAND.to_owned())
}

/// Set the channel, then confirm it with the code the miner reads back.
/// Messages come from the channel module, which never includes the URL.
async fn wizard_set_notifications(
    client: &mut RegistryClient,
    destination: String,
    read_code: impl FnOnce() -> Result<Option<String>>,
) -> Result<StepOutcome> {
    let sent = async {
        channel::validate_destination(&destination)?;
        channel::set_channel(client, &destination, false).await
    }
    .await;
    match sent {
        Ok(message) => print_indented(&message),
        Err(error) => return Ok(notification_failure(&error, channel::SET_COMMAND)),
    }
    let Some(code) = read_code()? else {
        println!(
            "  No code entered — confirm later with `{}`.",
            channel::CONFIRM_COMMAND
        );
        return Ok(StepOutcome::Outstanding(
            channel::CONFIRM_COMMAND.to_owned(),
        ));
    };
    let confirmed = async {
        channel::validate_code(&code)?;
        channel::confirm_for_setup(client, &code).await
    }
    .await;
    match confirmed {
        Ok(()) => {
            println!(
                "  Notification channel verified on {}.",
                client.config.resolved_network()
            );
            Ok(StepOutcome::Done)
        }
        Err(error) if error.is::<channel::NewCodeRequired>() => {
            Ok(notification_failure(&error, channel::SET_COMMAND))
        }
        Err(error) => Ok(notification_failure(&error, channel::CONFIRM_COMMAND)),
    }
}

fn notification_failure(error: &anyhow::Error, command: &str) -> StepOutcome {
    print_indented(&format!(
        "Notification setup failed: {}\nFinish it later with `{command}`.",
        escape_controls(&format!("{error:#}"))
    ));
    StepOutcome::Outstanding(command.to_owned())
}

fn print_indented(message: &str) {
    for line in message.lines() {
        println!("  {line}");
    }
}

/// Refresh the token, then fan the discount across the catalog. The token
/// refresh is folded in here (the wizard's other steps go through `dispatch`,
/// which refreshes before the command; the declare step calls the command
/// directly, so it does its own refresh).
async fn declare_all_products(
    cfg: Config,
    discount_bp: u32,
    assume_yes: bool,
) -> Result<DeclareOutcome> {
    let mut client = gm_miner_cli::client::RegistryClient::new(ensure_fresh_token(cfg).await?);
    cmd_declare_products(&mut client, None, discount_bp, assume_yes).await
}

/// Prompt for the catalog-wide discount percent, parsed into basis points.
/// A blank answer (or a non-TTY / `--yes`) returns `None` so the step skips.
fn prompt_discount(assume_yes: bool) -> Result<Option<u32>> {
    let Some(raw) = prompt_line(
        "Percent off retail to offer on every product (e.g. 5):",
        assume_yes,
    )?
    else {
        return Ok(None);
    };
    parse_discount_pct(&raw)
        .map(Some)
        .map_err(|e| anyhow::anyhow!(e))
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions intentionally panic on unexpected values"
)]
mod tests {
    use super::{
        closing_lines, describe_register_command, hotkey_or_default, payout_setup_failure, record,
        run_steps, wizard_declare_products, wizard_deploy, wizard_has_provider_key, wizard_login,
        wizard_payout_address, wizard_payout_address_choice, wizard_provider_keys,
        wizard_register_hotkey, wizard_set_payout_address, Config, ProviderKeys, StepOutcome,
        WizardFlow, PAYOUT_ADDRESS_BAD_SIGNATURE_CODE, PAYOUT_ADDRESS_ERROR_CODE_PREFIX,
    };
    use super::{wizard_notifications, wizard_notifications_choice};
    use gm_miner_cli::config::{NetworkEntry, TokenEntry};
    use gm_miner_cli::{
        client::RegistryClient,
        notifications::channel::{
            CONFIRM_COMMAND as NOTIFY_CONFIRM_COMMAND, SET_COMMAND as NOTIFY_SET_COMMAND,
        },
        wizard::StepChoice,
    };
    use serde_json::json;
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn a_blank_hotkey_answer_registers_the_default_hotkey() {
        let hotkey = hotkey_or_default(None);
        assert_eq!(hotkey, "default");
        assert_eq!(
            describe_register_command(None, Some("miner"), Some(&hotkey)),
            "gmcli register-hotkey --wallet miner --hotkey default"
        );
        assert_eq!(hotkey_or_default(Some("hk1".to_owned())), "hk1");
    }

    /// The banner that must appear if and only if onboarding actually finished.
    const SUCCESS_BANNER: &str = "All set";

    fn outstanding_after(outcomes: Vec<StepOutcome>) -> Vec<String> {
        let mut outstanding = Vec::new();
        for outcome in outcomes {
            assert_eq!(record(outcome, &mut outstanding), WizardFlow::Continue);
        }
        outstanding
    }

    #[test]
    fn a_run_where_every_step_ran_is_the_only_one_that_claims_success() {
        let rendered =
            closing_lines(&outstanding_after(vec![StepOutcome::Done; 6]), false).join("\n");
        assert!(rendered.contains(SUCCESS_BANNER), "{rendered}");
        assert!(rendered.contains("gmcli status"), "{rendered}");
    }

    #[test]
    fn a_skipped_step_suppresses_the_success_banner() {
        // The bug this pins: the wizard printed the skip notice *and then* the
        // success banner, so a miner left onboarding believing offers were
        // live. Asserting the skip line alone passes against that exact bug —
        // the absence of the banner is the assertion that matters.
        let outstanding = outstanding_after(vec![
            StepOutcome::Done,
            StepOutcome::Done,
            StepOutcome::Done,
            StepOutcome::Done,
            StepOutcome::Outstanding("gmcli declare-products --discount-pct 5".to_owned()),
        ]);
        let rendered = closing_lines(&outstanding, false).join("\n");

        assert!(
            !rendered.contains(SUCCESS_BANNER),
            "a run that declared nothing must not claim success:\n{rendered}"
        );
        assert!(
            rendered.contains("Not finished — 1 step(s) still to do:"),
            "{rendered}"
        );
        assert!(
            rendered.contains("  $ gmcli declare-products --discount-pct 5"),
            "{rendered}"
        );
    }

    #[test]
    fn every_outstanding_step_is_named_with_the_command_that_finishes_it() {
        let outstanding = outstanding_after(vec![
            StepOutcome::Outstanding("gmcli login".to_owned()),
            StepOutcome::Done,
            StepOutcome::Outstanding("gmcli set-api-keys".to_owned()),
            StepOutcome::Outstanding("gmcli deploy".to_owned()),
            StepOutcome::Done,
        ]);
        let rendered = closing_lines(&outstanding, false).join("\n");

        assert!(!rendered.contains(SUCCESS_BANNER), "{rendered}");
        assert!(rendered.contains("3 step(s) still to do"), "{rendered}");
        for command in ["gmcli login", "gmcli set-api-keys", "gmcli deploy"] {
            assert!(rendered.contains(&format!("  $ {command}")), "{rendered}");
        }
    }

    #[test]
    fn stopping_partway_never_claims_success_and_does_not_imply_a_full_list() {
        // `n` leaves the later steps unattempted, so the outstanding list is
        // partial — the copy must not read as "here is everything left".
        let mut outstanding = Vec::new();
        assert_eq!(
            record(
                StepOutcome::Outstanding("gmcli login".to_owned()),
                &mut outstanding
            ),
            WizardFlow::Continue
        );
        assert_eq!(
            record(StepOutcome::Stop, &mut outstanding),
            WizardFlow::Stop
        );

        let rendered = closing_lines(&outstanding, true).join("\n");
        assert!(!rendered.contains(SUCCESS_BANNER), "{rendered}");
        assert!(
            rendered.contains("the remaining steps were not attempted"),
            "{rendered}"
        );
        assert!(rendered.contains("  $ gmcli login"), "{rendered}");
        assert!(rendered.contains("Re-run `gmcli init`"), "{rendered}");
        assert!(!rendered.contains("still to do"), "{rendered}");
    }

    #[test]
    fn stopping_at_the_very_first_step_prints_no_empty_outstanding_block() {
        let rendered = closing_lines(&[], true).join("\n");
        assert!(!rendered.contains(SUCCESS_BANNER), "{rendered}");
        assert!(!rendered.contains("Outstanding from"), "{rendered}");
        assert!(rendered.contains("Re-run `gmcli init`"), "{rendered}");
    }

    // ── the real step mappings ───────────────────────────────────────────
    //
    // The tests above inject synthetic outcomes, which pins `closing_lines`
    // but not what feeds it: reverting any step's early return to `Done`
    // leaves them green. These drive the real step functions.
    //
    // `assume_yes` stands in for a non-interactive stdin throughout — both
    // short-circuit the same prompts — so nothing here blocks on input.

    use crate::test_support::ConfigDirGuard;

    /// A miner at the very start: no hotkey, no token, no keys, no worker.
    fn fresh_config() -> Config {
        Config {
            active_network: Some("testnet".to_owned()),
            ..Default::default()
        }
    }

    fn command_of(outcome: &StepOutcome) -> &str {
        match outcome {
            StepOutcome::Outstanding(command) => command,
            other => panic!("expected an outstanding step, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_register_step_with_no_input_is_outstanding() {
        let outcome = wizard_register_hotkey(&fresh_config(), true)
            .await
            .expect("step runs");
        assert!(
            command_of(&outcome).starts_with("gmcli register-hotkey"),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_keys_step_with_no_keys_entered_is_outstanding() {
        let outcome = wizard_provider_keys(None, &fresh_config(), true).expect("step runs");
        assert_eq!(command_of(&outcome), "gmcli set-api-keys");
    }

    #[test]
    fn a_near_only_key_is_not_treated_as_empty() {
        let keys = ProviderKeys {
            near: Some("near-key".to_owned()),
            ..ProviderKeys::default()
        };
        assert!(wizard_has_provider_key(&keys));
    }

    #[test]
    fn a_redpill_only_key_is_not_treated_as_empty() {
        let keys = ProviderKeys {
            redpill: Some("redpill-key".to_owned()),
            ..ProviderKeys::default()
        };
        assert!(wizard_has_provider_key(&keys));
    }

    #[tokio::test]
    async fn a_deploy_step_blocked_on_a_missing_provider_key_is_outstanding() {
        let outcome = wizard_deploy(fresh_config(), true)
            .await
            .expect("step runs");
        assert_eq!(command_of(&outcome), "gmcli deploy");
    }

    #[tokio::test]
    async fn a_declare_step_with_no_discount_entered_is_outstanding() {
        let outcome = wizard_declare_products(fresh_config(), true)
            .await
            .expect("step runs");
        assert_eq!(
            command_of(&outcome),
            "gmcli declare-products --discount-pct <pct>"
        );
    }

    #[tokio::test]
    async fn a_skipped_payout_address_step_is_outstanding() {
        let outcome = wizard_payout_address(fresh_config(), true)
            .await
            .expect("step runs");
        assert_eq!(command_of(&outcome), "gmcli payout-address set <0x…>");
        let rendered = closing_lines(&[command_of(&outcome).to_owned()], false).join("\n");
        assert!(!rendered.contains(SUCCESS_BANNER), "{rendered}");
    }

    #[tokio::test]
    async fn an_explicitly_skipped_payout_address_step_is_outstanding() {
        let outcome = wizard_payout_address_choice(
            fresh_config(),
            "gmcli payout-address set <0x…>",
            gm_miner_cli::wizard::StepChoice::Skip,
            None,
        )
        .await
        .expect("step runs");
        assert_eq!(command_of(&outcome), "gmcli payout-address set <0x…>");
        let rendered = closing_lines(&[command_of(&outcome).to_owned()], false).join("\n");
        assert!(!rendered.contains(SUCCESS_BANNER), "{rendered}");
    }

    fn payout_config(api_url: &str) -> Config {
        Config {
            active_network: Some("testnet".to_owned()),
            networks: std::collections::HashMap::from([(
                "testnet".to_owned(),
                NetworkEntry {
                    api_url: Some(api_url.to_owned()),
                    tokens: Some(TokenEntry {
                        access_token: Some("test-jwt".to_owned()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn a_noninteractive_payout_setup_leaves_signature_confirmation_outstanding() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "capabilities": ["payout-address"]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/miners/me/payout-address/challenge"))
            .and(body_json(json!({
                "chain": "base",
                "address": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "message": "canonical message",
                "coldkey": "5ColdkeyExample",
                "address": "0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa",
                "expires_at": "2026-12-01T10:30:00Z"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let outcome = wizard_set_payout_address(
            payout_config(&server.uri()),
            "gmcli payout-address set <0x…>",
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            false,
        )
        .await
        .expect("noninteractive setup returns a wizard outcome");

        assert_eq!(
            command_of(&outcome),
            "gmcli payout-address confirm <signature>"
        );
    }

    #[tokio::test]
    async fn a_payout_challenge_endpoint_failure_is_outstanding_not_an_init_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "capabilities": ["payout-address"]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/miners/me/payout-address/challenge"))
            .respond_with(ResponseTemplate::new(503).set_body_json(json!({
                "detail": {"code": "chain_owner_unavailable"}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let outcome = wizard_set_payout_address(
            payout_config(&server.uri()),
            "gmcli payout-address set <0x…>",
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            false,
        )
        .await
        .expect("registry failure is recorded as outstanding");

        assert_eq!(command_of(&outcome), "gmcli payout-address set <0x…>");
    }

    #[test]
    fn payout_setup_retries_a_challenge_after_bad_signature() {
        let error = anyhow::anyhow!(
            "confirm payout address failed. Registry response: \
             {PAYOUT_ADDRESS_ERROR_CODE_PREFIX}{PAYOUT_ADDRESS_BAD_SIGNATURE_CODE}"
        );

        let (message, outcome) = payout_setup_failure(&error, "gmcli payout-address set <0x…>");

        assert!(
            message.contains(&format!(
                "{PAYOUT_ADDRESS_ERROR_CODE_PREFIX}{PAYOUT_ADDRESS_BAD_SIGNATURE_CODE}"
            )),
            "{message}"
        );
        assert!(
            message.contains(
                "retry with `gmcli payout-address confirm <signature>` before it expires"
            ),
            "{message}"
        );
        assert_eq!(
            command_of(&outcome),
            "gmcli payout-address confirm <signature>"
        );
    }

    #[test]
    fn payout_setup_does_not_retry_for_a_code_with_a_bad_signature_prefix() {
        let error = anyhow::anyhow!(
            "confirm payout address failed. Registry response: \
             {PAYOUT_ADDRESS_ERROR_CODE_PREFIX}{PAYOUT_ADDRESS_BAD_SIGNATURE_CODE}_invalid"
        );

        let (_, outcome) = payout_setup_failure(&error, "gmcli payout-address set <0x…>");

        assert_eq!(command_of(&outcome), "gmcli payout-address set <0x…>");
    }

    #[test]
    fn expired_payout_challenge_keeps_set_as_the_outstanding_command() {
        let error = anyhow::anyhow!(
            "confirm payout address failed. Registry response: error=challenge_expired"
        );

        let (message, outcome) = payout_setup_failure(&error, "gmcli payout-address set <0x…>");

        assert!(message.contains("error=challenge_expired"), "{message}");
        assert!(
            message.contains("gmcli payout-address set <0x…>"),
            "{message}"
        );
        assert_eq!(command_of(&outcome), "gmcli payout-address set <0x…>");
    }

    #[tokio::test]
    async fn a_login_step_that_cannot_run_unattended_is_outstanding() {
        let _guard = ConfigDirGuard::new();
        let outcome = wizard_login(None, None, true).await.expect("step runs");
        assert_eq!(command_of(&outcome), "gmcli login");
    }

    #[tokio::test]
    async fn a_deploy_step_over_a_registered_worker_is_done_not_outstanding() {
        // The other direction: a step that is genuinely satisfied must report
        // `Done`, or every run would hold back the banner and the summary
        // would be as wrong as the one it replaced — just wrong the other way.
        let mut cfg = fresh_config();
        cfg.networks
            .entry("testnet".to_owned())
            .or_default()
            .workers
            .push(gm_miner_cli::config::WorkerRecord {
                worker_id: "worker-1".to_owned(),
                ..Default::default()
            });

        assert_eq!(
            wizard_deploy(cfg, true).await.expect("step runs"),
            StepOutcome::Done
        );
    }

    #[tokio::test]
    async fn a_run_that_finishes_nothing_reaches_the_closing_summary_without_the_banner() {
        // The composition, through the real steps and the real fold: a fresh
        // miner who supplies no input finishes none of the six, and the
        // summary that follows must not claim success. This is what a
        // synthetic-outcome test cannot catch — reverting any step's early
        // return to `Done` drops it from this list and the count fails.
        let _guard = ConfigDirGuard::new();
        let (outstanding, stopped) = run_steps(None, None, fresh_config(), true)
            .await
            .expect("a fully non-interactive run completes");

        assert!(!stopped, "nothing answered `n`");
        assert_eq!(outstanding.len(), 7, "{outstanding:?}");
        for expected in [
            "gmcli register-hotkey",
            "gmcli login",
            "gmcli set-api-keys",
            "gmcli deploy",
            "gmcli declare-products",
            "gmcli payout-address set",
            "gmcli notifications set -",
        ] {
            assert!(
                outstanding.iter().any(|c| c.starts_with(expected)),
                "missing {expected}: {outstanding:?}"
            );
        }

        let rendered = closing_lines(&outstanding, stopped).join("\n");
        assert!(
            !rendered.contains(SUCCESS_BANNER),
            "a run that finished nothing must not claim success:\n{rendered}"
        );
    }

    // ── notifications step ──────────────────────────────────────────────

    const NOTIFY_PATH: &str = "/miners/me/notifications";
    const NOTIFY_CONFIRM_PATH: &str = "/miners/me/notifications/confirm";
    const APPRISE_URL: &str = "tgram://bottoken/chat";

    fn channel_body(verified: bool) -> serde_json::Value {
        json!({
            "channel": "telegram",
            "destination_fingerprint": "telegram:aabbccddeeffaabb",
            "digest_enabled": false,
            "verified": verified,
            "pending": !verified,
            "code_expires_at": null,
            "last_success_at": null,
            "consecutive_failures": 0,
            "auto_disabled": false,
        })
    }

    async fn mount(server: &MockServer, verb: &str, route: &str, reply: ResponseTemplate, n: u64) {
        Mock::given(method(verb))
            .and(path(route))
            .respond_with(reply)
            .expect(n)
            .mount(server)
            .await;
    }

    fn no_channel() -> ResponseTemplate {
        ResponseTemplate::new(404).set_body_json(json!({"error": "no_subscription"}))
    }

    fn code(value: &'static str) -> impl FnOnce() -> anyhow::Result<Option<String>> {
        move || Ok(Some(value.to_owned()))
    }

    async fn accept_set_and_forbid_confirm(server: &MockServer) {
        let set = ResponseTemplate::new(200).set_body_json(channel_body(false));
        mount(server, "PUT", NOTIFY_PATH, set, 1).await;
        mount(
            server,
            "POST",
            NOTIFY_CONFIRM_PATH,
            ResponseTemplate::new(200),
            0,
        )
        .await;
    }

    fn no_code() -> anyhow::Result<Option<String>> {
        Err(anyhow::anyhow!("the code prompt must not be reached"))
    }

    #[tokio::test]
    async fn a_notifications_step_without_a_login_is_outstanding() {
        let outcome = wizard_notifications(fresh_config(), true)
            .await
            .expect("step runs");
        assert_eq!(command_of(&outcome), NOTIFY_SET_COMMAND);
    }

    #[tokio::test]
    async fn a_noninteractive_notifications_step_skips_and_prints_the_command() {
        let server = MockServer::start().await;
        mount(&server, "GET", NOTIFY_PATH, no_channel(), 1).await;
        mount(&server, "PUT", NOTIFY_PATH, ResponseTemplate::new(200), 0).await;

        let outcome = wizard_notifications(payout_config(&server.uri()), true)
            .await
            .expect("step runs");

        assert_eq!(command_of(&outcome), NOTIFY_SET_COMMAND);
    }

    #[tokio::test]
    async fn a_pending_channel_is_not_treated_as_set() {
        let server = MockServer::start().await;
        let pending = ResponseTemplate::new(200).set_body_json(channel_body(false));
        mount(&server, "GET", NOTIFY_PATH, pending, 1).await;

        let outcome = wizard_notifications(payout_config(&server.uri()), true)
            .await
            .expect("step runs");

        assert_eq!(command_of(&outcome), NOTIFY_SET_COMMAND);
    }

    #[tokio::test]
    async fn a_verified_channel_completes_the_notifications_step() {
        let server = MockServer::start().await;
        let verified = ResponseTemplate::new(200).set_body_json(channel_body(true));
        mount(&server, "GET", NOTIFY_PATH, verified, 1).await;

        let outcome = wizard_notifications(payout_config(&server.uri()), true)
            .await
            .expect("step runs");

        assert_eq!(outcome, StepOutcome::Done);
    }

    #[tokio::test]
    async fn an_unreadable_channel_status_is_outstanding_not_an_init_error() {
        let server = MockServer::start().await;
        mount(&server, "GET", NOTIFY_PATH, ResponseTemplate::new(500), 1).await;

        let outcome = wizard_notifications(payout_config(&server.uri()), true)
            .await
            .expect("a registry failure is recorded as outstanding");

        assert_eq!(command_of(&outcome), NOTIFY_SET_COMMAND);
    }

    async fn choose(
        server: &MockServer,
        choice: StepChoice,
        destination: Option<&str>,
        read_code: impl FnOnce() -> anyhow::Result<Option<String>>,
    ) -> StepOutcome {
        let mut client = RegistryClient::new(payout_config(&server.uri()));
        wizard_notifications_choice(
            &mut client,
            choice,
            destination.map(str::to_owned),
            read_code,
        )
        .await
        .expect("step runs")
    }

    #[tokio::test]
    async fn skipping_the_notifications_step_sends_nothing_and_is_outstanding() {
        let server = MockServer::start().await;
        mount(&server, "PUT", NOTIFY_PATH, ResponseTemplate::new(200), 0).await;

        let outcome = choose(&server, StepChoice::Skip, None, no_code).await;

        assert_eq!(command_of(&outcome), NOTIFY_SET_COMMAND);
    }

    #[tokio::test]
    async fn stopping_at_the_notifications_step_stops_the_wizard() {
        let server = MockServer::start().await;
        mount(&server, "PUT", NOTIFY_PATH, ResponseTemplate::new(200), 0).await;

        let outcome = choose(&server, StepChoice::Stop, None, no_code).await;

        assert_eq!(outcome, StepOutcome::Stop);
    }

    #[tokio::test]
    async fn a_blank_notification_url_sends_nothing_and_is_outstanding() {
        let server = MockServer::start().await;
        mount(&server, "PUT", NOTIFY_PATH, ResponseTemplate::new(200), 0).await;

        let outcome = choose(&server, StepChoice::Run, None, no_code).await;

        assert_eq!(command_of(&outcome), NOTIFY_SET_COMMAND);
    }

    #[tokio::test]
    async fn a_set_and_confirm_completes_the_notifications_step() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(NOTIFY_PATH))
            .and(body_json(
                json!({"destination": APPRISE_URL, "digest_enabled": false}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(channel_body(false)))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(NOTIFY_CONFIRM_PATH))
            .and(body_json(json!({"code": "123456"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(channel_body(true)))
            .expect(1)
            .mount(&server)
            .await;

        let outcome = choose(&server, StepChoice::Run, Some(APPRISE_URL), code("123456")).await;

        assert_eq!(outcome, StepOutcome::Done);
    }

    #[tokio::test]
    async fn a_rejected_confirmation_code_leaves_confirm_outstanding() {
        let server = MockServer::start().await;
        let set = ResponseTemplate::new(200).set_body_json(channel_body(false));
        mount(&server, "PUT", NOTIFY_PATH, set, 1).await;
        let rejected = ResponseTemplate::new(400)
            .set_body_json(json!({"error": "code_invalid", "attempts_remaining": 4}));
        mount(&server, "POST", NOTIFY_CONFIRM_PATH, rejected, 1).await;

        let outcome = choose(&server, StepChoice::Run, Some(APPRISE_URL), code("123456")).await;

        assert_eq!(command_of(&outcome), NOTIFY_CONFIRM_COMMAND);
    }

    #[tokio::test]
    async fn an_unusable_code_leaves_set_outstanding() {
        for error in ["code_expired", "code_exhausted", "channel_not_allowed"] {
            let server = MockServer::start().await;
            let set = ResponseTemplate::new(200).set_body_json(channel_body(false));
            mount(&server, "PUT", NOTIFY_PATH, set, 1).await;
            let lapsed = ResponseTemplate::new(400).set_body_json(json!({"error": error}));
            mount(&server, "POST", NOTIFY_CONFIRM_PATH, lapsed, 1).await;

            let outcome = choose(&server, StepChoice::Run, Some(APPRISE_URL), code("123456")).await;

            assert_eq!(command_of(&outcome), NOTIFY_SET_COMMAND, "{error}");
        }
    }

    #[tokio::test]
    async fn confirmation_requires_a_verified_channel_to_finish_setup() {
        let mut inactive = channel_body(false);
        inactive["pending"] = json!(false);
        for (status, body, expected) in [
            (
                200,
                channel_body(false),
                StepOutcome::Outstanding(NOTIFY_CONFIRM_COMMAND.to_owned()),
            ),
            (
                200,
                inactive,
                StepOutcome::Outstanding(NOTIFY_SET_COMMAND.to_owned()),
            ),
            (409, json!({"error": "already_verified"}), StepOutcome::Done),
        ] {
            let server = MockServer::start().await;
            let set = ResponseTemplate::new(200).set_body_json(channel_body(false));
            mount(&server, "PUT", NOTIFY_PATH, set, 1).await;
            let reply = ResponseTemplate::new(status).set_body_json(body);
            mount(&server, "POST", NOTIFY_CONFIRM_PATH, reply, 1).await;

            let outcome = choose(&server, StepChoice::Run, Some(APPRISE_URL), code("123456")).await;
            assert_eq!(outcome, expected);
        }
    }

    #[tokio::test]
    async fn a_malformed_code_is_not_sent_and_leaves_confirm_outstanding() {
        let server = MockServer::start().await;
        accept_set_and_forbid_confirm(&server).await;

        let outcome = choose(&server, StepChoice::Run, Some(APPRISE_URL), code("12345")).await;

        assert_eq!(command_of(&outcome), NOTIFY_CONFIRM_COMMAND);
    }

    #[tokio::test]
    async fn a_blank_code_leaves_confirm_outstanding() {
        let server = MockServer::start().await;
        accept_set_and_forbid_confirm(&server).await;

        let outcome = choose(&server, StepChoice::Run, Some(APPRISE_URL), || Ok(None)).await;

        assert_eq!(command_of(&outcome), NOTIFY_CONFIRM_COMMAND);
    }

    #[tokio::test]
    async fn a_failed_set_does_not_ask_for_a_code_and_leaves_set_outstanding() {
        let server = MockServer::start().await;
        let cooldown = ResponseTemplate::new(429).insert_header("retry-after", "60");
        mount(&server, "PUT", NOTIFY_PATH, cooldown, 1).await;
        mount(
            &server,
            "POST",
            NOTIFY_CONFIRM_PATH,
            ResponseTemplate::new(200),
            0,
        )
        .await;

        let outcome = choose(&server, StepChoice::Run, Some(APPRISE_URL), no_code).await;

        assert_eq!(command_of(&outcome), NOTIFY_SET_COMMAND);
    }

    #[tokio::test]
    async fn an_invalid_notification_url_is_not_sent() {
        let server = MockServer::start().await;
        mount(&server, "PUT", NOTIFY_PATH, ResponseTemplate::new(200), 0).await;
        let too_long = "x".repeat(2049);

        let outcome = choose(&server, StepChoice::Run, Some(&too_long), no_code).await;

        assert_eq!(command_of(&outcome), NOTIFY_SET_COMMAND);
    }

    #[test]
    fn a_done_step_records_nothing() {
        let mut outstanding = Vec::new();
        assert_eq!(
            record(StepOutcome::Done, &mut outstanding),
            WizardFlow::Continue
        );
        assert_eq!(outstanding, [] as [std::string::String; 0]);
    }
}
