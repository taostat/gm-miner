//! gmcli CLI.
//!
//! Subcommands:
//!   set-api-keys     — persist provider API keys to ~/.gmcli/config.json
//!   deploy           — trust-correct single-shot deploy: fetch approved hashes,
//!                      deploy via Phala Cloud, verify hashes, register image
//!   login            — Taostats device-code OAuth flow
//!   doctor           — preflight checklist (network, login, keys, phala, hotkey)
//!   register-hotkey  — record the serving hotkey (bring-your-own ss58, or
//!                      print the btcli register command to run yourself)
//!   register-image   — re-register the deployed miner's image hashes (hidden)
//!   declare-product  — declare a single offer (--provider X --model Y --discount-pct N)
//!   declare-products — fan out one discount over the whole catalog, or one provider
//!   undeclare-product  — withdraw a single offer (--provider X --model Y)
//!   undeclare-products — withdraw every standing offer (--all) or one provider's
//!   status           — registration state + per-product eligibility and rates
//!                      (the hidden `list-products` alias runs the same code)
//!   pricing          — rank your offers against the eligible field
//!   sources          — list sourcing routes with capability vs admission status
//!   payout-address   — set, confirm and show a coldkey-authorised Base USDC address
//!   update           — upgrade gmcli in place to the latest release
//!   worker add       — attach a new data-plane CVM under the existing hotkey
//!   worker list      — list the hotkey's live workers and the image version each runs
//!   worker remove    — deregister a worker and delete its Phala CVM (`--keep-cvm` keeps it)
//!
//! Every command resolves a [`Network`] profile (testnet/mainnet) carrying the
//! subnet `netuid`, chain websocket, and default registry URL. The selection
//! is sticky: `--network` / `--testnet` persists it for later commands.
//!
//! Pricing follows the registry's pct-discount model: a miner declares
//! a single `discount_bp` in `[0, 9990]` per (provider, model) offer, and
//! the gateway derives the miner payout as
//! `retail × (10_000 − discount_bp) / 10_000` at settlement.
//!
//! `main.rs` is pure coordination — the clap surface plus the [`dispatch`] /
//! [`dispatch_worker`] routers. Every command handler lives in a focused
//! submodule under [`mod@commands`].

#![forbid(unsafe_code)]

mod commands;
#[cfg(test)]
mod test_support;

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use chrono::Timelike as _;
use clap::{Parser, Subcommand};
use gm_miner_cli::{
    client::RegistryClient,
    deploy::DEFAULT_BOOT_TIMEOUT_SECS,
    network::Network,
    notifications::{channel, Listing, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE},
    pricing::parse_discount_pct,
    types::Provider,
};

#[cfg(not(hippius_preview))]
use crate::commands::deploy::{cmd_deploy_subcommand, deploy_args_from_flags};
use crate::commands::deploy::{
    cmd_publish_image_version, cmd_register_image_subcommand, cmd_worker_list, cmd_worker_remove,
    CvmTeardown,
};
#[cfg(any(test, not(hippius_preview)))]
use crate::commands::deploy::{cmd_worker_add, WorkerRegistration};
use crate::commands::doctor::cmd_doctor;
use crate::commands::earnings::cmd_earnings;
use crate::commands::fun::{cmd_gm, cmd_moon};
#[cfg(hippius_preview)]
use crate::commands::hosting;
use crate::commands::hotkey::cmd_register_hotkey;
use crate::commands::keys::SetApiKeysArgs;
use crate::commands::notifications::{
    cmd_notifications_confirm, cmd_notifications_list, cmd_notifications_off,
    cmd_notifications_set, cmd_notifications_status,
};
use crate::commands::payout_address::{
    cmd_payout_address_confirm, cmd_payout_address_set, cmd_payout_address_show,
    interactive_terminal, validate_address_shape,
};
use crate::commands::persist::{cmd_login, ensure_fresh_token, load_config};
use crate::commands::pricing::cmd_pricing;
use crate::commands::products::{
    cmd_declare_product, cmd_declare_products, cmd_status, cmd_undeclare_product,
    cmd_undeclare_products, DeclareArgs,
};
use crate::commands::sources::cmd_sources;
use crate::commands::streaming_check::cmd_check_streaming;
use crate::commands::update::cmd_update;
use crate::commands::wizard::cmd_init;
#[cfg(hippius_preview)]
use gm_miner_cli::hosting::{Cloud, Registration};

// Re-exports so the in-file `mod tests` block can keep reaching items it moved
// out via `super::` paths, unchanged. Each name here is referenced only by the
// tests, so the block is `cfg(test)`-gated to stay clippy-clean in real builds.
#[cfg(test)]
use crate::commands::deploy::{
    cmd_deploy, existing_worker_id_for, reject_secondary_worker_deploy, DeployArgs,
};
#[cfg(test)]
use crate::commands::products::filter_catalog;
#[cfg(test)]
use crate::commands::status_error;
#[cfg(test)]
use crate::commands::wizard::{
    has_deployed_worker, has_valid_login, hotkey_step_done, provider_keys_done,
};
#[cfg(test)]
use gm_miner_cli::types::Product;

#[derive(Parser)]
#[command(
    name = "gmcli",
    version,
    about = "gm miner CLI — manage your miner's registration, products, and prices",
    after_help = "Examples:\n  \
        gmcli login                       # authenticate (mainnet by default)\n  \
        gmcli --network testnet login     # authenticate against testnet\n  \
        gmcli doctor                      # preflight checklist before deploying\n  \
        gmcli status                      # registration + products\n\n\
        Pass --network (or --testnet) to select a network. Unless the command\n\
        says otherwise, gmcli remembers your choice for later commands."
)]
struct Cli {
    /// Network to target: `testnet` or `mainnet` (default: mainnet).
    ///
    /// Unless the command says otherwise, gmcli saves this choice for later
    /// commands. `--testnet` is shorthand for `--network testnet`.
    #[arg(long, global = true, value_name = "NETWORK")]
    network: Option<Network>,

    /// Shorthand for `--network testnet`.
    #[arg(long, global = true, conflicts_with = "network")]
    testnet: bool,

    /// Override the registry API URL (flag only; use `GM_REGISTRY_URL` env var for
    /// per-run overrides that should not be persisted — see `load_config`).
    #[arg(long, global = true)]
    api_url: Option<String>,

    #[command(subcommand)]
    command: Command,
}

impl Cli {
    /// The network the user explicitly selected this run, if any. `--testnet`
    /// is folded in as `Network::Testnet`. `None` means "use the sticky stored
    /// selection" (see [`load_config`]).
    fn explicit_network(&self) -> Option<Network> {
        self.network.or(self.testnet.then_some(Network::Testnet))
    }
}

#[derive(Subcommand)]
enum Command {
    /// Persist provider API keys to ~/.gmcli/config.json (mode 0600).
    ///
    /// Each flag, if provided, replaces the stored value.  Omitted flags
    /// leave existing values intact.  Key values are never echoed back.
    /// Worker backend provenance is derived from the upstream selectors at deploy time.
    #[command(after_help = "Examples:\n  \
        gmcli set-api-keys --anthropic sk-ant-...\n  \
        gmcli set-api-keys --openai sk-... --google AIza...\n  \
        gmcli set-api-keys --chutes cpk-...\n  \
        gmcli set-api-keys --zai zai-...\n  \
        gmcli set-api-keys --moonshot sk-...\n  \
        gmcli set-api-keys --deepinfra ...\n  \
        gmcli set-api-keys --kubetee sk-...\n  \
        gmcli set-api-keys --engy sk-...\n  \
        gmcli set-api-keys --moonmath sk-...\n  \
        gmcli set-api-keys --anthropic-upstream bedrock --bedrock-region us-east-1 \\\n  \
          --bedrock-api-key brk-...\n  \
        gmcli set-api-keys --openai-upstream azure --azure-openai-endpoint https://my-resource.openai.azure.com \\\n  \
          --azure-openai-api-key ...\n  \
        gmcli set-api-keys --anthropic-upstream foundry \\\n  \
          --azure-foundry-endpoint https://my-resource.services.ai.azure.com \\\n  \
          --azure-foundry-api-key ... --azure-foundry-tenant-id ... \\\n  \
          --azure-foundry-subscription-id ... --azure-foundry-resource-group ... \\\n  \
          --azure-foundry-client-id ... --azure-foundry-client-secret ...")]
    SetApiKeys {
        #[command(flatten)]
        flags: Box<SetApiKeysArgs>,
    },

    #[cfg_attr(
        not(hippius_preview),
        doc = " Deploy the miner to Phala Cloud with trust-correct hash verification."
    )]
    #[cfg_attr(
        hippius_preview,
        doc = " Deploy on Phala (default) or prepare an offline Hippius plan."
    )]
    ///
    /// Reads provider API keys from ~/.gmcli/config.json (set them first
    /// with `gmcli set-api-keys`), selects the registry-approved image for
    /// this gmcli release (no Docker build), submits the compose stack to
    /// Phala Cloud, verifies the deployed CVM's measured hashes match the
    /// registry approval, then registers the image automatically.
    /// `--image-repo` instead builds and pushes your own image, which needs
    /// Docker and a public registry.
    ///
    /// Authentication uses a Phala Cloud API key — set
    /// `PHALA_API_KEY` / `PHALA_CLOUD_API_KEY`, pass `--phala-api-key`, or
    /// run `phala login` before deploying.
    #[command(after_help = "Examples:\n  \
        gmcli deploy\n\n\
        Advanced (build and push your own image):\n  \
        gmcli deploy --image-repo ghcr.io/<owner>/gm-miner")]
    Deploy {
        #[command(flatten)]
        flags: Box<DeployFlags>,
    },

    /// Authenticate with Taostats (device-code OAuth flow) and store
    /// credentials in ~/.gmcli/config.json.
    #[command(after_help = "Examples:\n  \
        gmcli login\n  \
        gmcli --network testnet login\n  \
        gmcli login --no-browser")]
    Login {
        /// Do not automatically open the browser.
        #[arg(long)]
        no_browser: bool,
    },

    /// Register this miner's image compose hash + capabilities with the registry.
    ///
    /// The normal operator flow uses `gmcli deploy` which verifies and
    /// registers in one step.  Use this subcommand only for re-registering
    /// without redeploying (e.g. after a registry resync or for debugging).
    ///
    /// The compose + OS image hashes are read automatically from the
    /// deployed CVM via `phala cvms get <app-id> --json`; the CVM must
    /// already be deployed (`gmcli deploy`).
    #[command(hide = true)]
    RegisterImage {
        /// Phala Cloud app id of the deployed CVM (e.g. `app_abc123`).
        #[arg(long)]
        app_id: String,
    },

    /// Compute a released image's compose/OS hashes and publish them to the
    /// target network's registry allow-list.
    ///
    /// Run by the release pipeline, not operators. dstack's `compose_hash` is
    /// re-derivable offline (sha256 over the canonical `app_compose`
    /// serialization) and `os_image_hash` is the pinned OS image's published
    /// measurement, so this needs no Phala Cloud deploy: it renders the
    /// compose for the target network and computes both hashes from source.
    /// `--output` writes request JSON without publishing; otherwise the
    /// command POSTs requests to `/admin/image-versions` using
    /// `REGISTRY_ADMIN_KEY`.
    #[command(hide = true)]
    PublishImageVersion {
        #[command(flatten)]
        flags: Box<PublishImageVersionFlags>,
    },

    /// Render upstream key slot exports for the container entrypoint.
    #[command(hide = true)]
    SlotEnv {
        /// Provider id: anthropic, openai, gemini, chutes, zai, moonshot, deepinfra, kubetee, engy, or moonmath.
        #[arg(long)]
        provider: Provider,

        /// Name of the environment variable holding the semicolon-separated keys.
        #[arg(long = "env-var")]
        env_var: String,
    },

    /// Check the container environment, then run the entrypoint with only the
    /// checked variables and the image's own.
    #[command(hide = true)]
    StartEnv {
        /// The entrypoint and its arguments.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<std::ffi::OsString>,
    },

    /// Render the Envoy config from the base template and upstream files.
    #[command(hide = true)]
    RenderEnvoy {
        /// Directory holding base.yaml and upstreams/.
        #[arg(long)]
        template_dir: PathBuf,

        /// Where to write the rendered config.
        #[arg(long)]
        out: PathBuf,

        /// Variant for a provider that ships variant files, as provider=variant.
        #[arg(long = "select", value_parser = parse_selection)]
        select: Vec<(String, String)>,
    },

    #[cfg(hippius_preview)]
    #[command(hide = true)]
    HippiusStart {
        /// Serve only the fixed synthetic fixtures against an isolated mock.
        #[arg(long)]
        local_test: bool,
        /// Private test package with a disposable node key and a loopback mock.
        #[arg(long, conflicts_with = "local_test")]
        pilot_test: bool,
        /// Run the native synthetic testnet responder with no provider egress.
        #[arg(long, conflicts_with_all = ["local_test", "pilot_test"])]
        testnet_canary: bool,
    },

    /// Alias for `status` — the product table is folded into `status`.
    ///
    /// Kept so existing muscle memory and scripts keep working; it runs the
    /// same code as `status`.
    #[command(hide = true, alias = "products")]
    ListProducts,

    /// Run a preflight checklist before deploying.
    ///
    /// Prints a green/red checklist of everything a deploy needs: the active
    /// network, login state, provider keys, the `phala` CLI and its API key,
    /// and whether your hotkey is registered on the subnet. Each red line
    /// names the command that fixes it.
    #[command(after_help = "Examples:\n  \
        gmcli doctor\n  \
        gmcli --network testnet doctor")]
    Doctor {
        #[cfg(hippius_preview)]
        #[command(flatten)]
        hosting: CloudOptions,
    },

    /// Show each worker's status and image, last successful attestation, any
    /// attestation error, recovery details and unverified key slots; each
    /// offered product's worker coverage and eligibility with ineligibility
    /// reasons and hints; and the worker's recorded gateway traffic by
    /// provider/model.
    ///
    /// No requests are sent to the worker.
    #[command(after_help = "Examples:\n  \
        gmcli check-streaming\n  \
        gmcli --network testnet check-streaming")]
    CheckStreaming,

    /// Record the hotkey your miner serves under.
    ///
    /// Two flows. If you already registered a hotkey elsewhere (a browser
    /// wallet, another machine), pass `--hotkey-ss58 <addr>` and gmcli just
    /// records it — no btcli needed. If you have not, omit `--hotkey-ss58` and
    /// pass `--wallet`/`--hotkey`: gmcli prints the btcli register command for
    /// you to run yourself, then verifies the result via read-only chain state.
    #[command(after_help = "Examples:\n  \
        gmcli register-hotkey --hotkey-ss58 5GrwvaEF...     # already registered elsewhere\n  \
        gmcli --network testnet register-hotkey --wallet miner --hotkey default\n  \
        gmcli register-hotkey --wallet miner --hotkey default --yes  # non-interactive")]
    RegisterHotkey {
        /// The ss58 address of a hotkey you already registered elsewhere.
        /// When set, gmcli records it (verifying via btcli if present) and
        /// never registers anything. When omitted, gmcli resolves the local
        /// btcli hotkey and prints the register command for you to run.
        #[arg(long = "hotkey-ss58", value_name = "SS58")]
        hotkey_ss58: Option<String>,

        /// btcli coldkey (wallet) name. Required for the assisted flow.
        #[arg(long)]
        wallet: Option<String>,

        /// btcli hotkey name under the wallet. Required for the assisted flow.
        #[arg(long)]
        hotkey: Option<String>,

        /// Skip prompts (install offers, ss58 paste prompt) for non-interactive use.
        #[arg(long)]
        yes: bool,
    },

    /// Declare a single miner-product offer.
    ///
    /// One POST to `/miners/products`. The offer can be a buyer product from
    /// the catalog, or a sourcing route from `gmcli sources` — a route settles
    /// on the buyer product's retail, which the output names. For batch
    /// declarations against the whole catalog (or one provider's slice), use
    /// `declare-products`.
    ///
    /// Before sending, prints what the discount works out to per Mtok on
    /// every dimension the product prices — input and output, plus prompt
    /// cache, audio, image and long-context rates where the model has them — and
    /// asks you to confirm the discount.
    #[command(after_help = "Examples:\n  \
        gmcli declare-product --provider anthropic --model claude-opus-4-8 --discount-pct 5\n  \
        gmcli declare-product --provider openai --model gpt-5.5 --discount-pct 10.5\n  \
        gmcli declare-product --provider deepinfra --model zai-org/GLM-5.2 --discount-pct 5   # a sourcing route; see `gmcli sources`")]
    DeclareProduct {
        /// Provider: anthropic, openai, gemini, chutes, zai, moonshot, deepinfra, kubetee, engy, or moonmath.
        #[arg(long)]
        provider: Provider,

        /// Model identifier, e.g. `claude-sonnet-4-6`. For a sourcing route
        /// this is the upstream's model id, e.g. `zai-org/GLM-5.2`.
        #[arg(long)]
        model: String,

        /// Legacy upstream model id for transport diagnostics. Bedrock selector
        /// mappings come from the network's registry; omit this option.
        #[arg(long = "upstream-model", value_name = "ID")]
        upstream_model: Option<String>,

        /// Percent off retail; range [0, 99.90]. You will receive
        /// (100 - PCT)% of retail on every dimension the product prices
        /// (e.g. `--discount-pct 10.5` means you keep 89.5% of every
        /// per-Mtok dollar, on input, output, and any cache, audio, image or
        /// long-context rate the model carries). `0` is at retail; the
        /// `99.90` cap keeps the per-request revenue strictly positive.
        #[arg(long = "discount-pct", value_name = "PCT", value_parser = parse_discount_pct)]
        discount_bp: u32,

        /// Skip the confirmation prompt. A non-interactive stdin skips it
        /// too, so scripted declarations keep working without this flag.
        ///
        /// The prompt confirms the discount, which is what is sent. The
        /// per-dimension prices printed above it are what that discount
        /// works out to at the retail this run fetched — the registry
        /// resolves them against its own retail when it records the offer.
        #[arg(long)]
        yes: bool,
    },

    /// Fan a single discount out across multiple offers.
    ///
    /// Discovers products via the public `GET /products` endpoint, filters
    /// by `--provider` when set, then POSTs one offer per surviving direct
    /// entry. Cloud-backed providers are checked against the registry's
    /// `upstream-model-echo` capability and skipped because bulk requests carry
    /// no deployment binding.
    /// Per-product failures are reported individually and do not abort the
    /// loop — the final summary lists ok/err counts.
    ///
    /// Lists what the discount works out to on every direct target before sending,
    /// and asks you to confirm the discount once for the whole batch.
    #[command(after_help = "Examples:\n  \
        gmcli declare-products --discount-pct 5            # direct/API-key catalog entries\n  \
        gmcli declare-products --provider openai --discount-pct 10  # direct only; use declare-product for Azure")]
    DeclareProducts {
        /// Optional provider filter. When set, only products from this
        /// provider are declared. Omit to fan out over the whole catalog.
        #[arg(long)]
        provider: Option<Provider>,

        /// Percent off retail; range [0, 99.90]. You will receive
        /// (100 - PCT)% of retail on every dimension each product prices,
        /// applied to every product the fan-out touches.
        #[arg(long = "discount-pct", value_name = "PCT", value_parser = parse_discount_pct)]
        discount_bp: u32,

        /// Skip the confirmation prompt. A non-interactive stdin skips it
        /// too, so scripted declarations keep working without this flag.
        ///
        /// The prompt confirms the discount, which is what is sent. The
        /// per-dimension prices printed above it are what that discount
        /// works out to at the retail this run fetched — the registry
        /// resolves them against its own retail when it records the offer.
        #[arg(long)]
        yes: bool,
    },

    /// Withdraw a single miner-product offer.
    ///
    /// One DELETE to `/miners/products/{provider}/{model}`. The registry
    /// keeps the offer row for audit (`is_offered` goes false, reason
    /// `withdrawn_by_miner`) rather than deleting it, and withdrawal is
    /// fully reversible — re-running `declare-product` re-offers the pair —
    /// which is why there is no confirmation prompt.
    #[command(after_help = "Examples:\n  \
        gmcli undeclare-product --provider anthropic --model claude-sonnet-4-6\n  \
        gmcli undeclare-product --provider deepinfra --model zai-org/GLM-5.2   # a sourcing route")]
    UndeclareProduct {
        /// Provider: anthropic, openai, gemini, chutes, zai, moonshot, deepinfra, kubetee, engy, or moonmath.
        #[arg(long)]
        provider: Provider,

        /// Model identifier, e.g. `claude-sonnet-4-6`. For a sourcing route
        /// this is the upstream's model id, e.g. `zai-org/GLM-5.2`.
        #[arg(long)]
        model: String,
    },

    /// Withdraw every standing offer, or one provider's slice.
    ///
    /// Reads your offers from the registry and DELETEs each one still
    /// offered; rows already withdrawn are skipped. Withdrawing everything
    /// is a revenue decision, so the scope must be spelled out — `--all` or
    /// `--provider`. Reversible: `declare-product` / `declare-products`
    /// re-offer what this withdraws.
    #[command(
        group = clap::ArgGroup::new("undeclare_scope")
            .required(true)
            .multiple(false),
        after_help = "Examples:\n  \
        gmcli undeclare-products --provider openai   # one provider's offers\n  \
        gmcli undeclare-products --all               # every standing offer"
    )]
    UndeclareProducts {
        /// Withdraw only this provider's standing offers.
        #[arg(long, group = "undeclare_scope")]
        provider: Option<Provider>,

        /// Withdraw every standing offer across all providers.
        #[arg(long, group = "undeclare_scope")]
        all: bool,
    },

    /// Show the miner's current registration status and per-product eligibility.
    ///
    /// Lists each declared offer with the per-Mtok rate you receive at
    /// current retail, plus whether it is offered and eligible. An offer
    /// priced beyond input and output is marked `(+N more)` and its other
    /// dimensions are listed under the table. Every ineligible offer is
    /// listed underneath with the registry's reason and what to do about it.
    #[command(after_help = "Examples:\n  \
        gmcli status\n  \
        gmcli --network testnet status")]
    Status,

    /// Show how your offers rank on price against the eligible field.
    ///
    /// Price is one input to routing: depending on the routing strategy, an
    /// eligible offer dearer than the field is reached later or less often.
    /// Reports your rank, the size of the field, and its best/median cost per
    /// product — plus the products others serve and you do not. No other
    /// miner is named.
    #[command(after_help = "Examples:\n  \
        gmcli pricing\n  \
        gmcli --network testnet pricing")]
    Pricing,

    /// List sourcing routes, separating transport capability from registry
    /// admission.
    ///
    /// A sourcing route serves a buyer product from a cheaper upstream you
    /// hold a key for: you are paid the buyer product's retail less your
    /// discount, and keep the difference from what the upstream charges you.
    /// Shows each route's buyer product and retail, whether one of your
    /// workers is capable, whether you already offer it, and the current
    /// direct/cloud admission status. A transport probe is not admission.
    #[command(after_help = "Examples:\n  \
        gmcli sources\n  \
        gmcli --network testnet sources")]
    Sources,

    /// Upgrade gmcli in place to the latest release.
    ///
    /// Replaces this binary with the newest published release, wherever the
    /// installer put it. Needs no login and does not touch your config, keys,
    /// or workers. Nothing tells you when a new gmcli is out, so run this if a
    /// documented command reports `unrecognized subcommand`.
    #[command(after_help = "Examples:\n  \
        gmcli update")]
    Update,

    /// Show your miner's served earnings from the registry.
    ///
    /// Reports lifetime served value in USD and the latest finalized epochs.
    /// Reports on your own hotkey — taken from your login token,
    /// or the one recorded by `register-hotkey` — so there's nothing to pass.
    ///
    /// This is served value, not on-chain payments or profit. No btcli is needed.
    #[command(after_help = "Examples:\n  \
        gmcli earnings\n  \
        gmcli --network testnet earnings")]
    Earnings {
        /// Accepted for backwards compatibility; no install prompt is needed.
        #[arg(long, hide = true)]
        yes: bool,
    },

    /// Guided onboarding: walk a new miner through the whole setup in order.
    ///
    /// Runs the lifecycle one step at a time — register your hotkey, log in,
    /// set provider keys, deploy a worker, declare products — showing the
    /// exact command for each and asking before it runs. Steps already done
    /// (a recorded hotkey, a valid login, set keys, a deployed worker) are
    /// detected and skipped, so a returning miner breezes through.
    #[command(after_help = "Examples:\n  \
        gmcli init\n  \
        gmcli --network testnet init")]
    Init {
        #[cfg(hippius_preview)]
        #[command(flatten)]
        hosting: CloudOptions,
        /// Run non-interactively: never prompt. Each step runs if its inputs
        /// are already configured (stored keys, env, flags) and is skipped
        /// when it would otherwise need a prompt. Useful for a returning
        /// miner re-checking setup, or a scripted run.
        #[arg(long)]
        yes: bool,
    },

    /// gm. (prints a small sunrise and a time-of-day greeting)
    #[command(hide = true)]
    Gm,

    /// gn. (the quiet counterpart to `gm`)
    #[command(hide = true)]
    Moon,

    /// Manage the data-plane workers (Phala CVMs) attached to your hotkey.
    ///
    /// The first `gmcli deploy` creates the hotkey identity and worker
    /// #1 in one shot. Use `worker add` to attach further capacity under
    /// the same hotkey, `worker list` to see every worker's status, and
    /// `worker remove` to deregister one.
    Worker {
        #[command(subcommand)]
        command: WorkerCommand,
    },

    /// Read your notifications and manage your notification channel.
    ///
    /// The registry keeps recent events addressed to your hotkey or its
    /// workers, so `notifications list` works without setting up a channel.
    Notifications {
        #[command(subcommand)]
        command: NotificationsCommand,
    },

    /// Set, confirm or show the coldkey-authorised Base USDC payout address.
    PayoutAddress {
        #[command(subcommand)]
        command: PayoutAddressCommand,
    },
}

/// Phala CVM sizes with OS measurement references in the registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PhalaInstanceType {
    Small,
    Medium,
}

impl PhalaInstanceType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Small => "tdx.small",
            Self::Medium => "tdx.medium",
        }
    }
}

impl std::str::FromStr for PhalaInstanceType {
    type Err = std::io::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "tdx.small" => Ok(Self::Small),
            "tdx.medium" => Ok(Self::Medium),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "unsupported Phala instance type `{value}`; supported values are `tdx.small` and `tdx.medium` because the registry attests only these sizes"
                ),
            )),
        }
    }
}

#[cfg(hippius_preview)]
#[derive(clap::Args)]
pub(crate) struct CloudOptions {
    /// Hippius defaults to read-only checks. The testnet canary requires separate opt-in.
    #[arg(long, value_enum, default_value_t = Cloud::Phala)]
    cloud: Cloud,
    /// Two-letter Hippius region (defaults to FR).
    #[arg(long)]
    region: Option<String>,
}

/// Deploy flags shared by `gmcli deploy` (worker #1) and
/// `gmcli worker add` (further capacity).
#[derive(clap::Args)]
pub(crate) struct DeployFlags {
    #[cfg(hippius_preview)]
    #[command(flatten)]
    hosting: CloudOptions,

    #[cfg(hippius_preview)]
    /// Prepare a local Hippius plan and keys without contacting either cloud or the registry.
    #[arg(long)]
    prepare_only: bool,

    #[cfg(hippius_preview)]
    /// Billable operator testnet launch. Requires an approved image and explicit project.
    #[arg(long, conflicts_with = "prepare_only", requires_all = ["yes", "image_ref"])]
    launch_canary: Option<String>,

    #[cfg(hippius_preview)]
    /// Direct provider secret NAME for the plan, e.g. `OPENAI_API_KEY`. Repeat for more.
    /// Never supply a value. The worker's node credential is generated automatically.
    #[arg(long = "secret-name", requires = "prepare_only")]
    secret_names: Vec<String>,

    /// Pre-built digest-pinned image reference (registry/repo@sha256:...).
    ///
    /// Overrides the default. When set (or `GM_IMAGE_REF` is in env), this
    /// ref is embedded in the compose file directly with no build. When
    /// omitted, `gmcli deploy` defaults to this CLI release's approved
    /// image — a normal miner deploys the gm-published image and never
    /// builds. Pass `--image-repo` instead to build and push your own.
    #[arg(long, env = "GM_IMAGE_REF")]
    pub(crate) image_ref: Option<String>,

    /// Pin to a specific approved version by index (1 = newest).
    /// Defaults to this CLI release's supported image. Explicit selections must
    /// match the bundled deployment template.
    #[arg(long)]
    pub(crate) version: Option<usize>,

    #[cfg_attr(
        not(hippius_preview),
        doc = " Phala Cloud CVM name. Each worker needs its own name — a second"
    )]
    #[cfg_attr(
        hippius_preview,
        doc = " Cloud app name. Each worker needs its own name — a second"
    )]
    /// worker must pass e.g. `--app-name gm-miner-2`.
    #[arg(long, default_value = "gm-miner-1")]
    pub(crate) app_name: String,

    /// Staging directory for the rendered compose and pre-launch files (the
    /// full path used verbatim). Defaults to `dist/<app_name>` relative to
    /// the current directory. The secrets env file is never written here.
    #[cfg_attr(
        hippius_preview,
        doc = " Hippius only exports public Compose when a directory is given."
    )]
    #[arg(long)]
    pub(crate) dist_dir: Option<std::path::PathBuf>,

    /// Opt into building the miner image yourself: the public container
    /// registry repo to build and push to — Phala Cloud pulls the image from
    /// here. Most miners omit this and deploy the gm-published image. Example:
    /// `ghcr.io/<owner>/gm-miner`.
    #[arg(long, env = "GM_IMAGE_REPO")]
    pub(crate) image_repo: Option<String>,

    /// Image tag applied to the build before digest resolution.
    #[arg(long, env = "IMAGE_TAG", default_value = "v0.1.4")]
    pub(crate) image_tag: String,

    /// Phala Cloud CVM size. Supported values are `tdx.small` and `tdx.medium`;
    /// the registry attests only these sizes.
    #[arg(
        long,
        env = "PHALA_INSTANCE_TYPE",
        default_value = "tdx.medium",
        value_name = "INSTANCE_TYPE",
        value_parser = clap::value_parser!(PhalaInstanceType),
        help = "Phala CVM size (tdx.small or tdx.medium); the registry attests only these sizes"
    )]
    pub(crate) instance_type: PhalaInstanceType,

    /// Disk size for the CVM (with unit, e.g. `40G`).
    #[arg(long, env = "PHALA_DISK_SIZE", default_value = "40G")]
    pub(crate) disk_size: String,

    /// Phala KMS contract ID for a new CVM. Defaults to the registry's
    /// default allowed root; explicit IDs must name a non-expiring allowed root.
    #[arg(
        long,
        value_name = "ID",
        value_parser = clap::builder::NonEmptyStringValueParser::new()
    )]
    pub(crate) kms_contract_id: Option<String>,

    /// Repository root used as the Docker build context. Defaults to
    /// the current directory.
    #[arg(long)]
    pub(crate) repo_root: Option<std::path::PathBuf>,

    /// How long to wait for the CVM to boot and report its measured
    /// hashes via `phala cvms get --json` (seconds). Default: 300.
    #[arg(long, default_value_t = DEFAULT_BOOT_TIMEOUT_SECS)]
    pub(crate) boot_timeout_secs: u64,

    /// Phala Cloud API key. Overrides the stored key for this run only (not
    /// persisted). When omitted, gmcli uses `PHALA_API_KEY` /
    /// `PHALA_CLOUD_API_KEY`, then the key saved in config, then prompts.
    #[arg(long = "phala-api-key", value_name = "KEY")]
    pub(crate) phala_api_key: Option<String>,

    /// Skip interactive prompts (the Phala key paste, the `phala` install
    /// offer) for non-interactive use. A deploy that would need to prompt
    /// instead prints guidance and exits.
    #[arg(long)]
    pub(crate) yes: bool,

    /// Record acceptance of the gm miner terms without an interactive prompt.
    /// Equivalent to setting `GMCLI_ACCEPT_TERMS=1`. Lets scripted deploys
    /// proceed while still recording the accepted terms version locally and
    /// on the registry's miner record.
    #[arg(long)]
    pub(crate) accept_terms: bool,
}

/// Flags for `gmcli publish-image-version`.
#[derive(clap::Args)]
pub(crate) struct PublishImageVersionFlags {
    /// Digest-pinned released image reference (registry/repo@sha256:...).
    /// The compose is rendered around this exactly as `deploy` would.
    #[arg(long, env = "GM_IMAGE_REF")]
    pub(crate) image_ref: String,

    /// Registry admin API key (required unless `--output` is set).
    #[arg(
        long = "registry-admin-key",
        env = "REGISTRY_ADMIN_KEY",
        value_name = "KEY"
    )]
    pub(crate) registry_admin_key: Option<String>,

    /// Write computed request bodies as a JSON array without publishing them.
    #[arg(long, value_name = "FILE")]
    pub(crate) output: Option<PathBuf>,

    /// Release tag recorded on the published row (e.g. `v0.1.2`).
    #[arg(long)]
    pub(crate) git_tag: Option<String>,

    /// Release commit SHA (40-hex) recorded on the published row.
    #[arg(long)]
    pub(crate) git_commit: Option<String>,

    /// `owner/repo` slug recorded on the published row.
    #[arg(long, default_value = "taostat/gm-miner")]
    pub(crate) git_repo: String,
}

#[derive(Subcommand)]
enum WorkerCommand {
    /// Deploy (or register an already-deployed) CVM as a new worker under
    /// the existing hotkey. Same plumbing as `deploy`, routed to
    /// `POST /miners/{hotkey}/workers`. Generates a fresh per-worker
    /// node secret. Pass a distinct `--app-name` for each worker.
    Add {
        #[command(flatten)]
        flags: Box<DeployFlags>,
    },

    /// List the hotkey's live workers with per-worker status and last
    /// attestation (`GET /miners/{hotkey}/workers`).
    ///
    /// Each worker's image is named by matching its compose hash against
    /// `GET /image-versions`: the release tag and whether it is supported,
    /// deprecated (with the epoch its grace ends) or revoked. If that lookup
    /// fails the list still prints, showing the short compose hash.
    ///
    /// A suspended worker also reports when it is re-probed next and how many
    /// consecutive successful probes restore it; a worker whose upstream key
    /// failed to verify names the failing slot.
    List {
        #[cfg(hippius_preview)]
        /// Display only locally tracked workers and plans, without a network request.
        #[arg(long)]
        local: bool,
    },

    #[cfg(hippius_preview)]
    /// Compare local Phala records with the live registry. Defaults to a preview.
    /// No registry entries or VMs are deleted. Archived keys stay in the local config.
    Reconcile {
        /// Archive stale records locally after confirming the hotkey shown by the preview.
        #[arg(long, value_name = "HOTKEY")]
        archive_stale: Option<String>,
    },

    #[cfg(hippius_preview)]
    /// Rehearse Hippius launch, guest verification, reboot recovery and cleanup offline.
    /// Only the rehearsal journal changes. An explicit network applies to this run only.
    Rehearse {
        /// Local prepared Hippius app name.
        app_name: String,
        /// Synthetic account ID.
        #[arg(long)]
        account: String,
        /// Synthetic project ID.
        #[arg(long)]
        project: String,
        /// Fresh synthetic observations for one step. Omit to start or inspect.
        #[arg(long)]
        snapshot: Option<PathBuf>,
        /// Check the recovered VM and simulate one delete. Never delete anything.
        #[arg(long, requires = "snapshot", value_name = "VM_ID")]
        check_cleanup: Option<String>,
    },

    #[cfg(hippius_preview)]
    /// Recover a Hippius plan without launching. Read-only unless provisioning is explicit.
    Resume {
        /// Local Hippius app name.
        app_name: String,
        /// Recover a known VM only if its name and measured Compose input match.
        #[arg(long)]
        vm_id: Option<String>,
        /// Supply only the synthetic fixture to a verified testnet canary, never create a VM.
        #[arg(long)]
        provision_canary: bool,
        #[command(flatten)]
        exports: hosting::CanaryExports,
        /// Poll read-only Compute records for an applied public IPv4 for up to six minutes.
        #[arg(long)]
        wait_ip: bool,
        /// Re-export the public Compose bytes to this directory.
        #[arg(long)]
        dist_dir: Option<PathBuf>,
    },

    /// Deregister a worker from the registry (`DELETE
    /// /miners/{hotkey}/workers/{worker_id}`), drop its local record, then
    /// delete its Phala CVM (`phala cvms delete <app_id>`).
    ///
    #[cfg_attr(
        hippius_preview,
        doc = " For an unlinked Hippius plan, use its name and --keep-cvm to discard it and its keys. Only linked testnet canaries support --delete-canary.\n"
    )]
    /// Before anything changes, gmcli checks that the `phala` CLI is installed
    /// and Phala Cloud accepts the credential via `phala whoami` (skipped with
    /// `--keep-cvm`). The
    /// CVM is deleted only after the registry DELETE succeeds. If the CVM
    /// cannot be deleted, or its `app_id` is not tracked locally, the command
    /// says so, prints the `phala cvms delete` to run, and exits non-zero.
    Remove {
        /// The registry `worker_id` (ULID) of the worker to remove, or the
        /// `app_id` / `app_name` of a provisional (never registered) worker.
        worker_id: String,

        #[cfg(hippius_preview)]
        /// Delete only the named testnet Hippius canary and its disks. Repeat to check release.
        #[arg(long, value_name = "VM_ID", requires = "yes", conflicts_with_all = ["keep_cvm","phala_api_key"])]
        delete_canary: Option<String>,

        #[cfg(hippius_preview)]
        /// Confirm irreversible removal of the exact testnet canary.
        #[arg(long, requires = "delete_canary")]
        yes: bool,

        /// Keep the worker's Phala CVM running; only deregister it.
        #[arg(long)]
        keep_cvm: bool,

        /// Phala Cloud API key for the CVM delete (this run only, not
        /// persisted). When omitted, gmcli uses `PHALA_API_KEY` /
        /// `PHALA_CLOUD_API_KEY`, then the key saved in config, then the
        /// `phala` CLI login session.
        #[arg(
            long = "phala-api-key",
            value_name = "KEY",
            conflicts_with = "keep_cvm"
        )]
        phala_api_key: Option<String>,
    },
}

#[derive(Subcommand)]
enum NotificationsCommand {
    /// Set a notification channel and send a confirmation code.
    #[command(after_help = "Examples (replace placeholders):\n  \
        gmcli notifications set 'https://discord.com/api/webhooks/id/token'\n  \
        gmcli notifications set 'tgram://token/chat_id'\n  \
        gmcli notifications set 'slack://tokenA/tokenB/tokenC' --digest\n  \
        gmcli notifications set 'jsons://example.com/webhook'\n  \
        gmcli notifications set - < channel-url.txt\n\n\
        Pass - to read the URL from a pipe or file and keep it out of shell history.\n\
        The URL is never printed or saved by gmcli. Setting a channel replaces\n\
        the previous channel; confirm the code before notifications resume.")]
    Set {
        /// Apprise URL, or - to read from stdin without putting it in shell history.
        #[arg(value_name = "apprise-url")]
        apprise_url: String,
        /// Opt in to digests when available (digest delivery is not enabled in v1).
        #[arg(long)]
        digest: bool,
    },
    /// Confirm your channel with the six-digit code sent to it.
    Confirm {
        /// Six-digit confirmation code (expires after 15 minutes).
        code: String,
    },
    /// Show channel verification state and delivery health.
    Status,
    /// Remove your notification channel.
    Off,
    /// List your notifications, newest first, with times in UTC
    /// (`GET /miners/me/notifications/messages`).
    #[command(after_help = "Examples:\n  \
        gmcli notifications list\n  \
        gmcli notifications list --limit 50\n  \
        gmcli notifications list --before 1234\n  \
        gmcli notifications list --all")]
    List {
        /// How many to show, 1-100.
        #[arg(
            long,
            default_value_t = DEFAULT_PAGE_SIZE,
            value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_PAGE_SIZE)),
            conflicts_with = "all"
        )]
        limit: u32,
        /// Show notifications older than this id (the cursor the previous
        /// page printed).
        // The registry cursor is a positive signed BIGINT.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..(1_u64 << 63)), conflicts_with = "all")]
        before: Option<u64>,
        /// Fetch every page, up to the newest 1000 notifications.
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
enum PayoutAddressCommand {
    /// Request a payout-address challenge and print the btcli command to sign it.
    Set {
        /// Base EVM address (`0x` plus 40 hexadecimal characters).
        address: String,
    },
    /// Submit the coldkey signature returned by `btcli wallet sign`.
    Confirm {
        /// Signature over the exact message printed by `payout-address set`.
        signature: String,
    },
    /// Show the current address, pending challenge and append-only history.
    Show,
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args_os().len() == 1 && std::io::stdout().is_terminal() {
        println!("{}", banner());
    }
    let cli = Cli::parse();
    let log_filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into());
    tracing_subscriber::fmt().with_env_filter(log_filter).init();

    dispatch(cli).await
}

struct DispatchContext {
    network: Option<Network>,
    api_url: Option<String>,
}

impl DispatchContext {
    fn from_cli(cli: &Cli) -> Self {
        Self {
            network: cli.explicit_network(),
            api_url: cli.api_url.clone(),
        }
    }

    fn config(&self) -> Result<gm_miner_cli::config::Config> {
        load_config(self.network, self.api_url.clone())
    }

    async fn authenticated_config(&self) -> Result<gm_miner_cli::config::Config> {
        ensure_fresh_token(self.config()?).await
    }

    async fn client(&self) -> Result<RegistryClient> {
        Ok(RegistryClient::new(self.authenticated_config().await?))
    }

    #[cfg(not(hippius_preview))]
    async fn deploy(&self, flags: DeployFlags) -> Result<()> {
        cmd_deploy_subcommand(
            self.authenticated_config().await?,
            deploy_args_from_flags(flags),
            WorkerRegistration::First,
        )
        .await
    }

    #[cfg(hippius_preview)]
    async fn deploy(&self, flags: DeployFlags) -> Result<()> {
        hosting::deploy(self.config()?, flags, Registration::First).await
    }

    #[cfg(hippius_preview)]
    async fn doctor(&self, options: &CloudOptions) -> Result<()> {
        match options.cloud {
            Cloud::Phala => {
                hosting::phala_options(options)?;
                cmd_doctor(self.config()?).await
            }
            Cloud::Hippius => hosting::doctor(&self.config()?, options).await,
        }
    }

    #[cfg(hippius_preview)]
    async fn onboard(self, options: CloudOptions, yes: bool) -> Result<()> {
        match options.cloud {
            Cloud::Phala => {
                hosting::phala_options(&options)?;
                cmd_init(self.network, self.api_url, yes).await
            }
            Cloud::Hippius => hosting::onboard(&self.config()?, &options).await,
        }
    }
}

#[cfg(hippius_preview)]
fn start_hippius(local: bool, pilot: bool, canary: bool) -> Result<()> {
    use gm_miner_cli::hippius_start::{run, Mode};
    run(if canary {
        Mode::Canary
    } else if pilot {
        Mode::Pilot
    } else if local {
        Mode::Local
    } else {
        Mode::Disabled
    })
}

async fn dispatch(cli: Cli) -> Result<()> {
    let context = DispatchContext::from_cli(&cli);
    match cli.command {
        Command::SetApiKeys { flags } => flags.run(context.network),
        #[cfg(not(hippius_preview))]
        Command::Init { yes } => cmd_init(context.network, context.api_url, yes).await,
        #[cfg(hippius_preview)]
        Command::Init { yes, hosting } => context.onboard(hosting, yes).await,
        Command::Gm => {
            cmd_gm();
            Ok(())
        }
        Command::Moon => {
            cmd_moon();
            Ok(())
        }
        Command::Deploy { flags } => context.deploy(*flags).await,
        Command::Worker { command } => {
            dispatch_worker(command, context.network, context.api_url).await
        }
        Command::Login { no_browser } => {
            cmd_login(context.network, context.api_url, !no_browser).await
        }
        #[cfg(not(hippius_preview))]
        Command::Doctor { .. } => cmd_doctor(context.config()?).await,
        #[cfg(hippius_preview)]
        Command::Doctor { hosting } => context.doctor(&hosting).await,
        Command::CheckStreaming => cmd_check_streaming(context.authenticated_config().await?).await,
        Command::RegisterHotkey {
            hotkey_ss58,
            wallet,
            hotkey,
            yes,
        } => cmd_register_hotkey(&context.config()?, hotkey_ss58, wallet, hotkey, yes).await,
        Command::RegisterImage { app_id } => {
            cmd_register_image_subcommand(context.authenticated_config().await?, &app_id).await
        }
        Command::PublishImageVersion { flags } => {
            // This endpoint uses an admin key; OAuth must not block it.
            cmd_publish_image_version(&context.config()?, *flags).await
        }
        Command::SlotEnv { provider, env_var } => cmd_slot_env(&provider, &env_var),
        Command::StartEnv { command } => cmd_start_env(&command),
        #[cfg(hippius_preview)]
        Command::HippiusStart {
            local_test,
            pilot_test,
            testnet_canary,
        } => start_hippius(local_test, pilot_test, testnet_canary),
        Command::RenderEnvoy {
            template_dir,
            out,
            select,
        } => cmd_render_envoy(&template_dir, &out, select),
        Command::ListProducts | Command::Status => cmd_status(&mut context.client().await?).await,
        Command::Pricing => cmd_pricing(&mut context.client().await?).await,
        Command::Sources => cmd_sources(&mut context.client().await?).await,
        Command::Notifications { command } => dispatch_notifications(command, &context).await,
        Command::PayoutAddress { command } => dispatch_payout_address(command, &context).await,
        // Upgrades must work with expired tokens or a damaged config.
        Command::Update => cmd_update().await,
        Command::Earnings { .. } => cmd_earnings(&context.config()?).await,
        Command::DeclareProduct {
            provider,
            model,
            upstream_model,
            discount_bp,
            yes,
        } => {
            cmd_declare_product(
                &mut context.client().await?,
                &provider,
                &model,
                discount_bp,
                DeclareArgs {
                    upstream_model: upstream_model.as_deref(),
                    assume_yes: yes,
                },
            )
            .await
        }
        Command::DeclareProducts {
            provider,
            discount_bp,
            yes,
        } => cmd_declare_products(
            &mut context.client().await?,
            provider.as_ref(),
            discount_bp,
            yes,
        )
        .await
        // A declined standalone command succeeds; only the wizard needs its outcome.
        .map(|_| ()),
        Command::UndeclareProduct { provider, model } => {
            cmd_undeclare_product(&mut context.client().await?, &provider, &model).await
        }
        Command::UndeclareProducts {
            provider,
            // Clap enforces exactly one scope; provider=None already represents --all.
            all: _all,
        } => cmd_undeclare_products(&mut context.client().await?, provider.as_ref()).await,
    }
}

/// Route payout-address commands. Set validates the address before loading or
/// refreshing credentials, so malformed input never causes an HTTP request.
async fn dispatch_payout_address(
    command: PayoutAddressCommand,
    context: &DispatchContext,
) -> Result<()> {
    match command {
        PayoutAddressCommand::Set { address } => {
            validate_address_shape(&address)?;
            let _outcome = cmd_payout_address_set(
                &mut context.client().await?,
                &address,
                interactive_terminal(),
            )
            .await?;
            Ok(())
        }
        PayoutAddressCommand::Confirm { signature } => {
            cmd_payout_address_confirm(&mut context.client().await?, &signature).await
        }
        PayoutAddressCommand::Show => cmd_payout_address_show(&mut context.client().await?).await,
    }
}

fn cmd_slot_env(provider: &Provider, env_var: &str) -> Result<()> {
    if matches!(provider, Provider::Benchmark) {
        anyhow::bail!("benchmark does not use upstream key slots");
    }
    let node_secret = gm_miner_cli::deploy::non_empty_env("GM_NODE_SECRET").ok_or_else(|| {
        anyhow::anyhow!("GM_NODE_SECRET must be set to derive upstream key slots")
    })?;
    let raw = gm_miner_cli::deploy::non_empty_env(env_var)
        .ok_or_else(|| anyhow::anyhow!("{env_var} must be set to derive upstream key slots"))?;
    print!(
        "{}",
        gm_miner_cli::slots::render_slot_env_exports(provider.as_str(), &raw, &node_secret)?
    );
    Ok(())
}

/// Replace this process with `command`, run with only the variables
/// [`check_start_env`](gm_miner_cli::start_env::check_start_env) keeps.
fn cmd_start_env(command: &[std::ffi::OsString]) -> Result<()> {
    use std::os::unix::process::CommandExt as _;

    let checked = gm_miner_cli::start_env::check_start_env(std::env::vars_os())?;
    if !checked.dropped.is_empty() {
        eprintln!(
            "[start-env] not passing {} variable(s) the miner does not read: {}",
            checked.dropped.len(),
            checked.dropped.join(", ")
        );
    }
    let (program, args) = command
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("start-env needs a command to run"))?;
    let error = std::process::Command::new(program)
        .args(args)
        .env_clear()
        .envs(checked.kept)
        .exec();
    Err(anyhow::Error::new(error).context(format!("run {}", program.to_string_lossy())))
}

fn parse_selection(raw: &str) -> Result<(String, String), String> {
    raw.split_once('=')
        .filter(|(provider, variant)| !provider.is_empty() && !variant.is_empty())
        .map(|(provider, variant)| (provider.to_owned(), variant.to_owned()))
        .ok_or_else(|| format!("expected provider=variant, got '{raw}'"))
}

fn cmd_render_envoy(template_dir: &Path, out: &Path, select: Vec<(String, String)>) -> Result<()> {
    let selections = select.into_iter().collect();
    let rendered = gm_miner_cli::envoy_render::render(template_dir, &selections, &|name| {
        std::env::var(name).ok()
    })?;
    std::fs::write(out, rendered).with_context(|| format!("write {}", out.display()))
}

/// Route inbox and channel operations through the selected network's client.
async fn dispatch_notifications(
    command: NotificationsCommand,
    context: &DispatchContext,
) -> Result<()> {
    match command {
        NotificationsCommand::Set {
            apprise_url,
            digest,
        } => {
            let destination = channel::read_destination(apprise_url, std::io::stdin().lock())?;
            cmd_notifications_set(&mut context.client().await?, &destination, digest).await
        }
        NotificationsCommand::Confirm { code } => {
            channel::validate_code(&code)?;
            cmd_notifications_confirm(&mut context.client().await?, &code).await
        }
        NotificationsCommand::Status => {
            cmd_notifications_status(&mut context.client().await?).await
        }
        NotificationsCommand::Off => cmd_notifications_off(&mut context.client().await?).await,
        NotificationsCommand::List { limit, before, all } => {
            let listing = if all {
                Listing::All
            } else {
                Listing::Page { limit, before }
            };
            cmd_notifications_list(&mut context.client().await?, listing).await
        }
    }
}

#[cfg(hippius_preview)]
impl WorkerCommand {
    fn config(
        &self,
        explicit_network: Option<Network>,
        api_url: Option<String>,
    ) -> Result<gm_miner_cli::config::Config> {
        if matches!(
            self,
            Self::Rehearse { .. }
                | Self::Remove {
                    delete_canary: Some(_),
                    ..
                }
        ) {
            let mut cfg = gm_miner_cli::config::load()?;
            if let Some(network) = explicit_network {
                cfg.set_network(network);
            }
            return Ok(cfg);
        }
        load_config(explicit_network, api_url)
    }
}

/// Route worker subcommands after loading config and refreshing authentication.
async fn dispatch_worker(
    command: WorkerCommand,
    explicit_network: Option<Network>,
    api_url: Option<String>,
) -> Result<()> {
    #[cfg(hippius_preview)]
    let cfg = command.config(explicit_network, api_url)?;
    #[cfg(not(hippius_preview))]
    let cfg = load_config(explicit_network, api_url)?;
    match command {
        #[cfg(not(hippius_preview))]
        WorkerCommand::Add { flags } => {
            cmd_worker_add(
                ensure_fresh_token(cfg).await?,
                deploy_args_from_flags(*flags),
            )
            .await
        }
        #[cfg(hippius_preview)]
        WorkerCommand::Add { flags } => hosting::deploy(cfg, *flags, Registration::Add).await,
        #[cfg(hippius_preview)]
        WorkerCommand::List { local: true } => {
            hosting::list_local(&cfg).await;
            Ok(())
        }
        WorkerCommand::List { .. } => {
            #[cfg(hippius_preview)]
            hosting::list_plans(&cfg, true).await;
            cmd_worker_list(&mut RegistryClient::new(ensure_fresh_token(cfg).await?)).await
        }
        #[cfg(hippius_preview)]
        WorkerCommand::Reconcile { archive_stale } => {
            hosting::reconcile(ensure_fresh_token(cfg).await?, archive_stale.as_deref()).await
        }
        #[cfg(hippius_preview)]
        WorkerCommand::Rehearse {
            app_name,
            account,
            project,
            snapshot,
            check_cleanup,
        } => hosting::rehearse(
            &cfg,
            &app_name,
            &account,
            &project,
            snapshot.as_deref(),
            check_cleanup.as_deref(),
        ),
        #[cfg(hippius_preview)]
        WorkerCommand::Resume {
            app_name,
            vm_id,
            dist_dir,
            wait_ip,
            provision_canary,
            exports,
        } => {
            hosting::resume(
                &cfg,
                &app_name,
                vm_id.as_deref(),
                dist_dir.as_deref(),
                wait_ip,
                provision_canary,
                &exports,
            )
            .await
        }
        WorkerCommand::Remove {
            worker_id,
            keep_cvm,
            phala_api_key,
            #[cfg(hippius_preview)]
            delete_canary,
            #[cfg(hippius_preview)]
            yes,
        } => {
            #[cfg(hippius_preview)]
            if let Some(id) = delete_canary {
                anyhow::ensure!(
                    yes && explicit_network == Some(Network::Testnet),
                    "Canary removal requires explicit --network testnet and --yes"
                );
                return hosting::remove_canary(&cfg, &worker_id, &id).await;
            }
            #[cfg(hippius_preview)]
            if hosting::remove_local(&cfg, &worker_id, keep_cvm)? {
                return Ok(());
            }
            let cfg = ensure_fresh_token(cfg).await?;
            let cvm = if keep_cvm {
                CvmTeardown::Keep
            } else {
                let phala_api_key = gm_miner_cli::phala::non_interactive_key(
                    phala_api_key.as_deref(),
                    cfg.phala_api_key.as_deref(),
                );
                CvmTeardown::Delete { phala_api_key }
            };
            cmd_worker_remove(cfg, &worker_id, cvm).await
        }
    }
}

// ── Banner ───────────────────────────────────────────────────────────────────

/// The gm banner: block-letter GM art, version, and a time-of-day greeting.
fn banner() -> String {
    format!(
        " ██████╗ ███╗   ███╗\n\
         ██╔════╝ ████╗ ████║\n\
         ██║  ███╗██╔████╔██║\n\
         ██║   ██║██║╚██╔╝██║\n\
         ╚██████╔╝██║ ╚═╝ ██║\n\
          ╚═════╝ ╚═╝     ╚═╝\n\
         ───────────────────\n\
         gmcli v{version}\n\
         {greeting}",
        version = env!("CARGO_PKG_VERSION"),
        greeting = greeting()
    )
}

/// A short greeting keyed off the local hour.
pub(crate) fn greeting() -> &'static str {
    match chrono::Local::now().hour() {
        5..=11 => "gm. good morning.",
        12..=17 => "gm. good afternoon.",
        18..=21 => "gm. good evening.",
        _ => "gm. good night.",
    }
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests intentionally panic on unexpected values"
)]
mod tests {
    use super::{filter_catalog, status_error, Cli, Command, Product, Provider, WorkerCommand};
    use gm_miner_cli::types::{RetailDimensions, RetailPrice};

    #[test]
    fn status_error_surfaces_non_json_5xx_body() {
        // An intermediary returns a 502 with an HTML body — not JSON. The
        // error must name the status and carry the raw body verbatim so the
        // operator sees the real failure, not a generic JSON-parse error.
        let err = status_error(
            "register",
            reqwest::StatusCode::BAD_GATEWAY,
            "<html><body>502 Bad Gateway</body></html>",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("register failed"),
            "names the operation: {msg}"
        );
        assert!(msg.contains("502"), "names the status: {msg}");
        assert!(
            msg.contains("502 Bad Gateway"),
            "carries the raw body: {msg}"
        );
    }

    #[test]
    fn status_error_extracts_json_detail() {
        let err = status_error(
            "worker add",
            reqwest::StatusCode::CONFLICT,
            r#"{"detail":"hotkey already has a worker"}"#,
        );
        let msg = err.to_string();
        assert!(msg.contains("worker add failed (409"), "{msg}");
        assert!(msg.contains("hotkey already has a worker"), "{msg}");
        assert!(
            !msg.contains("detail"),
            "the JSON envelope must be unwrapped, not dumped: {msg}"
        );
    }

    fn p(provider: &Provider, model: &str, status: &str) -> Product {
        Product {
            provider: provider.as_str().to_owned(),
            model: model.to_owned(),
            status: status.to_owned(),
            retail_price: RetailPrice {
                dimensions: RetailDimensions {
                    input_per_mtok_ndollars: 3_000_000_000,
                    output_per_mtok_ndollars: 15_000_000_000,
                    ..Default::default()
                },
            },
        }
    }

    #[tokio::test]
    async fn worker_add_requires_a_tracked_worker_one() {
        use super::{cmd_worker_add, DeployArgs};
        use gm_miner_cli::config::{Config, NetworkEntry};

        // No tracked workers (fresh machine or an unmigrated legacy config):
        // `worker add` must refuse so the new worker can't be mistaken for
        // worker #1. The guard fires before any network/CVM work.
        let mut networks = std::collections::HashMap::new();
        networks.insert(
            "testnet".to_owned(),
            NetworkEntry {
                legacy_node_secret: Some("legacy-key".to_owned()),
                ..Default::default()
            },
        );
        let cfg = Config {
            networks,
            active_network: Some("testnet".to_owned()),
            provider_keys: None,
            phala_api_key: None,
            api_url_override: None,
            accepted_terms: None,
        };
        let args = DeployArgs {
            app_name: "gm-miner-2".to_owned(),
            project_dir: std::path::PathBuf::from("dist/gm-miner-2"),
            ..crate::commands::deploy::default_test_deploy_args()
        };

        let err = cmd_worker_add(cfg, args)
            .await
            .expect_err("worker add with no tracked worker #1 must be rejected");
        assert!(
            err.to_string().contains("no worker #1 is tracked"),
            "must direct the operator to deploy first; got: {err}"
        );
    }

    #[tokio::test]
    async fn worker_add_rejects_a_duplicate_app_name_before_any_deploy() {
        use super::{cmd_worker_add, DeployArgs};
        use gm_miner_cli::config::{Config, NetworkEntry, WorkerRecord};

        let mut networks = std::collections::HashMap::new();
        networks.insert(
            "testnet".to_owned(),
            NetworkEntry {
                workers: vec![WorkerRecord {
                    worker_id: "01J0A".to_owned(),
                    app_id: "app_01J0A".to_owned(),
                    app_name: "gm-miner-1".to_owned(),
                    node_secret: "secret".to_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        let cfg = Config {
            networks,
            active_network: Some("testnet".to_owned()),
            provider_keys: None,
            phala_api_key: None,
            api_url_override: None,
            accepted_terms: None,
        };

        // --app-name gm-miner-1 already exists; the guard must bail before
        // any CVM work. No network mock is wired, so a network call would
        // surface as a different error than the one asserted here.
        let args = DeployArgs {
            app_name: "gm-miner-1".to_owned(),
            project_dir: std::path::PathBuf::from("dist/gm-miner-1"),
            ..crate::commands::deploy::default_test_deploy_args()
        };

        let err = cmd_worker_add(cfg, args)
            .await
            .expect_err("a duplicate app name must be rejected up front");
        assert!(
            err.to_string().contains("already registered"),
            "error must name the duplicate; got: {err}"
        );
    }

    #[tokio::test]
    async fn worker_add_allows_retrying_a_provisional_app_name() {
        use super::{cmd_worker_add, DeployArgs};
        use gm_miner_cli::config::{Config, NetworkEntry, WorkerRecord};

        // A provisional *secondary* stub (empty worker_id, empty app_id, flag
        // set) is a `worker add` that never finished registration. Re-running
        // `worker add` with that name must get past the guards rather than
        // dead-end — so it fails later (here: no provider keys / network).
        let mut networks = std::collections::HashMap::new();
        networks.insert(
            "testnet".to_owned(),
            NetworkEntry {
                workers: vec![
                    WorkerRecord {
                        worker_id: "01J0A".to_owned(),
                        app_id: "app_01J0A".to_owned(),
                        app_name: "gm-miner-1".to_owned(),
                        node_secret: "secret-1".to_owned(),
                        ..Default::default()
                    },
                    WorkerRecord {
                        worker_id: String::new(),
                        app_id: String::new(),
                        app_name: "gm-miner-2".to_owned(),
                        node_secret: "provisional".to_owned(),
                        provisional_secondary: true,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        );
        let cfg = Config {
            networks,
            active_network: Some("testnet".to_owned()),
            provider_keys: None,
            phala_api_key: None,
            api_url_override: None,
            accepted_terms: None,
        };
        let args = DeployArgs {
            app_name: "gm-miner-2".to_owned(),
            project_dir: std::path::PathBuf::from("dist/gm-miner-2"),
            ..crate::commands::deploy::default_test_deploy_args()
        };

        let err = cmd_worker_add(cfg, args)
            .await
            .expect_err("no network is wired, so the retry fails past the guard");
        let msg = err.to_string();
        assert!(
            !msg.contains("already registered")
                && !msg.contains("in-flight worker #1")
                && !msg.contains("never registered"),
            "a provisional secondary stub must not block a retry; got: {msg}"
        );
    }

    #[tokio::test]
    async fn worker_add_rejects_a_provisional_primary_stub() {
        use super::{cmd_worker_add, DeployArgs};
        use gm_miner_cli::config::{Config, NetworkEntry, WorkerRecord};

        // A provisional primary stub (empty worker_id, empty app_id, flag
        // unset) belongs to `deploy`. `worker add` against it must refuse and
        // send the operator back to `deploy`, not reuse worker #1's secret.
        let mut networks = std::collections::HashMap::new();
        networks.insert(
            "testnet".to_owned(),
            NetworkEntry {
                workers: vec![WorkerRecord {
                    worker_id: String::new(),
                    app_id: String::new(),
                    app_name: "gm-miner-1".to_owned(),
                    node_secret: "primary-stub".to_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        let cfg = Config {
            networks,
            active_network: Some("testnet".to_owned()),
            provider_keys: None,
            phala_api_key: None,
            api_url_override: None,
            accepted_terms: None,
        };
        let args = DeployArgs {
            app_name: "gm-miner-1".to_owned(),
            project_dir: std::path::PathBuf::from("dist/gm-miner-1"),
            ..crate::commands::deploy::default_test_deploy_args()
        };

        let err = cmd_worker_add(cfg, args)
            .await
            .expect_err("a provisional primary stub must be rejected by worker add");
        assert!(
            err.to_string().contains("in-flight worker #1"),
            "must redirect to deploy; got: {err}"
        );
        assert!(
            err.to_string()
                .contains("`gmcli worker remove gm-miner-1 --keep-cvm` to discard the stub"),
            "the stub has no app_id, so the discard path must not end in an error: {err}"
        );
    }

    #[tokio::test]
    async fn worker_add_refuses_to_orphan_an_unregistered_cvm() {
        use super::{cmd_worker_add, DeployArgs};
        use gm_miner_cli::config::{Config, NetworkEntry, WorkerRecord};

        // A provisional record carrying a real app_id is a CVM that launched
        // but never registered. Re-running `worker add` must refuse and name
        // the orphan rather than silently deploying a second CVM.
        let mut networks = std::collections::HashMap::new();
        networks.insert(
            "testnet".to_owned(),
            NetworkEntry {
                workers: vec![WorkerRecord {
                    worker_id: String::new(),
                    app_id: "app_orphan".to_owned(),
                    app_name: "gm-miner-2".to_owned(),
                    node_secret: "provisional".to_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        let cfg = Config {
            networks,
            active_network: Some("testnet".to_owned()),
            provider_keys: None,
            phala_api_key: None,
            api_url_override: None,
            accepted_terms: None,
        };
        let args = DeployArgs {
            app_name: "gm-miner-2".to_owned(),
            project_dir: std::path::PathBuf::from("dist/gm-miner-2"),
            ..crate::commands::deploy::default_test_deploy_args()
        };

        let err = cmd_worker_add(cfg, args)
            .await
            .expect_err("a provisional CVM must block a re-deploy");
        let msg = err.to_string();
        assert!(
            msg.contains("app_orphan")
                && msg.contains("gmcli worker remove")
                && msg.contains("deletes that CVM"),
            "must name the orphaned CVM and how to tear it down; got: {msg}"
        );
    }

    #[test]
    fn existing_worker_id_carries_through_a_redeploy_stub() {
        use super::existing_worker_id_for;
        use gm_miner_cli::config::{Config, NetworkEntry, WorkerRecord};

        let mut networks = std::collections::HashMap::new();
        networks.insert(
            "testnet".to_owned(),
            NetworkEntry {
                workers: vec![WorkerRecord {
                    worker_id: "01J0A".to_owned(),
                    app_id: "app_01J0A".to_owned(),
                    app_name: "gm-miner-1".to_owned(),
                    node_secret: "s".to_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        let cfg = Config {
            networks,
            active_network: Some("testnet".to_owned()),
            provider_keys: None,
            phala_api_key: None,
            api_url_override: None,
            accepted_terms: None,
        };
        // A redeploy of a registered worker carries its worker_id, so a
        // mid-deploy failure can't erase it.
        assert_eq!(existing_worker_id_for(&cfg, "gm-miner-1"), "01J0A");
        // A brand-new worker has no id to carry.
        assert_eq!(existing_worker_id_for(&cfg, "gm-miner-2"), "");
    }

    // ── The worker-#1 guard (`deploy` / `register-image`) ────────────────────
    //
    // Which worker is #1 comes from the registry's live list, never from a
    // local record's position: local records are never pruned when a worker is
    // deregistered. These drive the real guard against a wiremock registry, so
    // no Phala Cloud, docker, or real network is involved.

    /// A local config holding `workers`, logged in against `registry_uri`.
    fn cfg_with_workers(
        registry_uri: Option<String>,
        workers: Vec<gm_miner_cli::config::WorkerRecord>,
    ) -> gm_miner_cli::config::Config {
        use gm_miner_cli::config::{Config, NetworkEntry, TokenEntry};

        let mut networks = std::collections::HashMap::new();
        networks.insert(
            "testnet".to_owned(),
            NetworkEntry {
                api_url: registry_uri,
                tokens: Some(TokenEntry {
                    access_token: Some("test-token".to_owned()),
                    token_expires_at: None,
                    refresh_token: None,
                }),
                workers,
                ..Default::default()
            },
        );
        Config {
            networks,
            active_network: Some("testnet".to_owned()),
            provider_keys: None,
            phala_api_key: None,
            api_url_override: None,
            accepted_terms: None,
        }
    }

    fn worker_record(worker_id: &str, app_name: &str) -> gm_miner_cli::config::WorkerRecord {
        gm_miner_cli::config::WorkerRecord {
            worker_id: worker_id.to_owned(),
            app_id: format!("app_{app_name}"),
            app_name: app_name.to_owned(),
            node_secret: format!("secret-{app_name}"),
            ..Default::default()
        }
    }

    fn registry_default_kms_roots() -> serde_json::Value {
        serde_json::json!({
            "roots": [{
                "ca_pubkey": "registry-default-ca",
                "kms_contract_id": "registry-default",
                "allowed_until": null,
                "is_default": true,
            }]
        })
    }

    fn assert_release_failure(error: &anyhow::Error, template_mismatch: bool) {
        let message = format!("{error:#}");
        if template_mismatch {
            assert!(
                message.contains(
                    "the local compose hash does not match an approved release for the chosen KMS root"
                ),
                "{message}"
            );
            assert!(message.contains("Update gmcli"), "{message}");
            assert!(
                message.contains("choose a supported --version"),
                "{message}"
            );
            assert!(message.contains("No CVM was created"), "{message}");
        } else {
            assert!(message.contains("no supported image"), "{message}");
            assert!(
                !message.contains("local gmcli compose template"),
                "unknown release should keep its distinct error: {message}"
            );
        }
    }

    /// Mount `GET /miners/me` + `GET /miners/{hotkey}/workers` returning
    /// exactly `live` — the workers the registry still knows about.
    async fn mock_registry_workers(live: &[(&str, &str)]) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/kms-roots"))
            .respond_with(ResponseTemplate::new(200).set_body_json(registry_default_kms_roots()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/miners/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "hotkey": "5HK",
                "status": "active",
                "last_attestation_at": null,
                "image_compose_hash": null,
                "products": [],
            })))
            .mount(&server)
            .await;

        let workers: Vec<serde_json::Value> = live
            .iter()
            .map(|(worker_id, created_at)| {
                serde_json::json!({
                    "worker_id": worker_id,
                    "endpoint": format!("https://{worker_id}.example.org"),
                    "status": "active",
                    "last_attestation_at": null,
                    "created_at": created_at,
                })
            })
            .collect();
        Mock::given(method("GET"))
            .and(path("/miners/5HK/workers"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "workers": workers })),
            )
            .mount(&server)
            .await;
        server
    }

    /// Regression (live testnet): a hotkey whose local config holds two
    /// deregistered workers ahead of the one live worker. `deploy` must accept
    /// a redeploy of that live worker — it *is* the registry's worker #1, even
    /// though it sits at local position 3. The old positional check called it
    /// "secondary" and left the operator's only serving worker un-redeployable.
    #[tokio::test]
    async fn deploy_allows_redeploying_the_live_worker_behind_dead_local_records() {
        use super::{reject_secondary_worker_deploy, RegistryClient, WorkerRegistration};

        // Only gm-testnet-zai-a is still registered.
        let server = mock_registry_workers(&[("01J0Z", "2026-07-03T00:00:00Z")]).await;
        let cfg = cfg_with_workers(
            Some(server.uri()),
            vec![
                worker_record("01J0A", "gm-testnet-miner-2"), // deregistered
                worker_record("01J0B", "gm-testnet-slots-c"), // deregistered
                worker_record("01J0Z", "gm-testnet-zai-a"),   // the live worker
            ],
        );
        let mut client = RegistryClient::new(cfg.clone());

        reject_secondary_worker_deploy(
            &cfg,
            &mut client,
            &WorkerRegistration::First,
            "gm-testnet-zai-a",
        )
        .await
        .expect("the only live worker is worker #1 whatever its local position");
    }

    #[tokio::test]
    async fn worker_add_rejects_missing_release_and_template_mismatch_before_cvm_creation() {
        use super::{cmd_deploy, DeployArgs, RegistryClient, WorkerRegistration};
        use gm_miner_cli::config::ProviderKeys;
        use gm_miner_cli::deploy::{DeployOutcome, PhalaClient, RegistryCredentials};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        struct NoDeploy {
            deploy_calls: AtomicUsize,
        }
        impl PhalaClient for NoDeploy {
            fn deploy(
                &self,
                _kms_contract_id: &str,
                _: &str,
                _: &ProviderKeys,
                _: &str,
                _: Option<&RegistryCredentials>,
                _: u64,
            ) -> anyhow::Result<DeployOutcome> {
                self.deploy_calls.fetch_add(1, Ordering::Relaxed);
                anyhow::bail!("unexpected CVM creation attempt");
            }
            fn existing_cvm_app_id(&self) -> anyhow::Result<Option<String>> {
                Ok(None)
            }
        }

        for (tag, pin, template_mismatch) in [
            ("v99.0.0", None, false),
            (concat!("v", env!("CARGO_PKG_VERSION")), None, true),
            ("v99.0.0", Some(1), true),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/kms-roots"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(registry_default_kms_roots()),
                )
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/image-versions"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "versions": [{
                        "git_tag": tag, "status": "supported", "notes": null,
                        "created_at": "2026-09-09T00:00:00Z",
                        "compose_hash": "incompatible-template", "os_image_hash": "wrong-os",
                        "image_ref": format!("ghcr.io/taostat/gm-miner@sha256:{}", "a".repeat(64))
                    }]
                })))
                .expect(1)
                .mount(&server)
                .await;
            let mut cfg = cfg_with_workers(Some(server.uri()), vec![]);
            cfg.provider_keys = Some(ProviderKeys {
                anthropic: Some("test-key".to_owned()),
                ..Default::default()
            });
            let args = DeployArgs {
                app_name: "new-worker".to_owned(),
                project_dir: std::path::PathBuf::from("unused"),
                image_tag: "unused".to_owned(),
                version: pin,
                ..crate::commands::deploy::default_test_deploy_args()
            };
            let mut client = RegistryClient::new(cfg.clone());
            let phala = NoDeploy {
                deploy_calls: AtomicUsize::new(0),
            };
            let error = cmd_deploy(
                &cfg,
                &mut client,
                &phala,
                &args,
                &WorkerRegistration::Add {
                    hotkey: "5HK".to_owned(),
                },
            )
            .await
            .expect_err("must fail before creating a CVM");
            assert_release_failure(&error, template_mismatch);
            assert_eq!(
                phala.deploy_calls.load(Ordering::Relaxed),
                0,
                "the CLI must reject the release before asking Phala to create a CVM"
            );
            assert!(server
                .received_requests()
                .await
                .expect("requests")
                .iter()
                .all(|request| request.method == "GET"));
        }
    }

    /// The invariant the guard exists for, preserved: `/miners/register`
    /// refreshes the oldest live worker, so a deploy aimed at a *live*
    /// secondary would overwrite worker #1. It must still be rejected — and
    /// before any CVM work.
    #[tokio::test]
    async fn deploy_rejects_a_secondary_worker_app_name() {
        use super::{cmd_deploy, DeployArgs, RegistryClient, WorkerRegistration};
        use gm_miner_cli::config::ProviderKeys;
        use gm_miner_cli::deploy::{DeployOutcome, PhalaClient, RegistryCredentials};

        struct UnusedPhala;
        impl PhalaClient for UnusedPhala {
            fn deploy(
                &self,
                _kms_contract_id: &str,
                _compose: &str,
                _keys: &ProviderKeys,
                _node_secret: &str,
                _registry_creds: Option<&RegistryCredentials>,
                _boot_timeout_secs: u64,
            ) -> anyhow::Result<DeployOutcome> {
                anyhow::bail!("the worker-#1 guard must bail before any CVM work")
            }

            fn existing_cvm_app_id(&self) -> anyhow::Result<Option<String>> {
                anyhow::bail!("the worker-#1 guard must bail before probing Phala")
            }
        }

        // Both workers are live; gm-miner-2 is the younger one — a secondary.
        let server = mock_registry_workers(&[
            ("01J0A", "2026-07-01T00:00:00Z"),
            ("01J0B", "2026-07-02T00:00:00Z"),
        ])
        .await;
        let cfg = cfg_with_workers(
            Some(server.uri()),
            vec![
                worker_record("01J0A", "gm-miner-1"),
                worker_record("01J0B", "gm-miner-2"),
            ],
        );

        let args = DeployArgs {
            app_name: "gm-miner-2".to_owned(),
            project_dir: std::path::PathBuf::from("dist/gm-miner-2"),
            ..crate::commands::deploy::default_test_deploy_args()
        };

        let mut client = RegistryClient::new(cfg.clone());
        let err = cmd_deploy(
            &cfg,
            &mut client,
            &UnusedPhala,
            &args,
            &WorkerRegistration::First,
        )
        .await
        .expect_err("a secondary worker app name must be rejected by deploy");
        assert!(
            err.to_string().contains("secondary worker"),
            "error must explain the secondary-worker rejection; got: {err}"
        );
    }

    #[tokio::test]
    async fn deploy_allows_retrying_a_provisional_primary_redeploy() {
        use super::{reject_secondary_worker_deploy, RegistryClient, WorkerRegistration};

        // A worker #1 redeploy under a new --app-name appended a provisional
        // stub after the registered primary, then failed. Retrying that same
        // deploy must NOT be rejected as secondary — the stub has no
        // worker_id, so it's an in-flight worker #1, recoverable on retry.
        // The registry has never seen it, so the guard makes no call at all:
        // the config below points at no registry, and the test still passes.
        let cfg = cfg_with_workers(
            None,
            vec![
                worker_record("01J0A", "gm-miner-1"),
                worker_record("", "gm-miner-1b"),
            ],
        );
        let mut client = RegistryClient::new(cfg.clone());

        reject_secondary_worker_deploy(
            &cfg,
            &mut client,
            &WorkerRegistration::First,
            "gm-miner-1b",
        )
        .await
        .expect("a provisional primary redeploy must be retryable");
    }

    #[tokio::test]
    async fn deploy_rejects_a_provisional_worker_add_stub() {
        use super::{reject_secondary_worker_deploy, RegistryClient, WorkerRegistration};
        use gm_miner_cli::config::WorkerRecord;

        // A `worker add` that launched a CVM then failed to register left a
        // provisional secondary stub. A plain `deploy --app-name` against it
        // must still be rejected — routing it through /miners/register would
        // overwrite worker #1 with the failed secondary's endpoint/secret.
        let cfg = cfg_with_workers(
            None,
            vec![
                worker_record("01J0A", "gm-miner-1"),
                WorkerRecord {
                    worker_id: String::new(),
                    provisional_secondary: true,
                    ..worker_record("", "gm-miner-2")
                },
            ],
        );
        let mut client = RegistryClient::new(cfg.clone());

        let err = reject_secondary_worker_deploy(
            &cfg,
            &mut client,
            &WorkerRegistration::First,
            "gm-miner-2",
        )
        .await
        .expect_err("a provisional worker-add stub must stay off the worker-#1 path");
        assert!(err.to_string().contains("secondary worker"), "got: {err}");
    }

    /// An untracked `--app-name` is a fresh worker #1 (or a replacement): the
    /// guard passes without asking the registry anything.
    #[tokio::test]
    async fn deploy_allows_an_untracked_app_name_without_a_registry_call() {
        use super::{reject_secondary_worker_deploy, RegistryClient, WorkerRegistration};

        let cfg = cfg_with_workers(None, vec![worker_record("01J0A", "gm-miner-1")]);
        let mut client = RegistryClient::new(cfg.clone());

        reject_secondary_worker_deploy(&cfg, &mut client, &WorkerRegistration::First, "gm-miner-9")
            .await
            .expect("an untracked app name is never secondary");
    }

    #[test]
    fn clap_accepts_discount_pct_for_single_declare() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "declare-product",
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-6",
            "--discount-pct",
            "10.55",
        ])
        .unwrap();

        assert!(matches!(
            cli.command,
            Command::DeclareProduct {
                discount_bp: 1055,
                ..
            }
        ));
    }

    #[test]
    fn clap_accepts_only_the_registry_attested_instance_types() {
        let deploy = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "deploy",
            "--instance-type",
            "tdx.small",
        ])
        .unwrap();
        assert!(matches!(
            deploy.command,
            Command::Deploy { flags } if flags.instance_type.as_str() == "tdx.small"
        ));

        let worker_add = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "worker",
            "add",
            "--instance-type",
            "tdx.medium",
        ])
        .unwrap();
        assert!(matches!(
            worker_add.command,
            Command::Worker {
                command: WorkerCommand::Add { flags }
            } if flags.instance_type.as_str() == "tdx.medium"
        ));
    }

    #[test]
    fn clap_rejects_unattested_instance_type_with_registry_context() {
        let result = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "deploy",
            "--instance-type",
            "tdx.xlarge",
        ]);
        assert!(
            result.is_err(),
            "expected an unsupported instance type to fail parsing"
        );
        let Some(err) = result.err() else {
            return;
        };
        let message = err.to_string();
        assert!(message.contains("tdx.xlarge"), "{message}");
        assert!(message.contains("tdx.small"), "{message}");
        assert!(message.contains("tdx.medium"), "{message}");
        assert!(
            message.contains("registry attests only these sizes"),
            "{message}"
        );
    }

    #[test]
    fn clap_accepts_upstream_model_for_single_declare() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "declare-product",
            "--provider",
            "openai",
            "--model",
            "gpt-5.5",
            "--discount-pct",
            "5",
            "--upstream-model",
            "deployment-gpt-55",
        ])
        .unwrap();

        assert!(matches!(
            cli.command,
            Command::DeclareProduct {
                upstream_model: Some(ref upstream_model),
                ..
            } if upstream_model == "deployment-gpt-55"
        ));
    }

    #[test]
    fn clap_accepts_discount_pct_for_fan_out_declare() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "declare-products",
            "--provider",
            "openai",
            "--discount-pct",
            "5",
        ])
        .unwrap();

        assert!(matches!(
            cli.command,
            Command::DeclareProducts {
                discount_bp: 500,
                ..
            }
        ));
    }

    #[test]
    fn clap_rejects_removed_discount_bp_flag() {
        let result = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "declare-product",
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-6",
            "--discount-bp",
            "500",
        ]);
        assert!(result.is_err(), "expected --discount-bp to be rejected");
        let Some(err) = result.err() else {
            return;
        };
        assert!(err.to_string().contains("unexpected argument"));
    }

    #[test]
    fn clap_accepts_a_single_undeclare() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "undeclare-product",
            "--provider",
            "deepinfra",
            "--model",
            "zai-org/GLM-5.2",
        ])
        .unwrap();

        assert!(matches!(
            cli.command,
            Command::UndeclareProduct {
                provider: Provider::DeepInfra,
                ref model,
            } if model == "zai-org/GLM-5.2"
        ));
    }

    #[test]
    fn clap_requires_a_scope_for_the_fan_out_undeclare() {
        // Withdrawing every offer is a revenue decision, so it has to be
        // spelled out — a bare `undeclare-products` must not mean `--all`.
        let result = <Cli as clap::Parser>::try_parse_from(["gmcli", "undeclare-products"]);
        assert!(result.is_err(), "expected a required scope");
    }

    #[test]
    fn clap_rejects_a_fan_out_undeclare_scoped_two_ways() {
        let result = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "undeclare-products",
            "--all",
            "--provider",
            "openai",
        ]);
        assert!(result.is_err(), "expected --all and --provider to conflict");
    }

    #[test]
    fn clap_accepts_all_for_the_fan_out_undeclare() {
        let cli = <Cli as clap::Parser>::try_parse_from(["gmcli", "undeclare-products", "--all"])
            .unwrap();

        assert!(matches!(
            cli.command,
            Command::UndeclareProducts {
                provider: None,
                all: true,
            }
        ));
    }

    #[test]
    fn filter_catalog_keeps_active_real_providers() {
        let products = [
            p(&Provider::Anthropic, "claude-sonnet-4-6", "active"),
            p(&Provider::OpenAI, "gpt-5.5", "active"),
            p(&Provider::Gemini, "gemini-2.5-pro", "active"),
        ];
        let kept = filter_catalog(&products, None);
        assert_eq!(kept.len(), 3);
    }

    #[test]
    fn filter_catalog_drops_deprecated() {
        let products = [
            p(&Provider::Anthropic, "claude-old", "deprecated"),
            p(&Provider::OpenAI, "gpt-5.5", "active"),
        ];
        let kept = filter_catalog(&products, None);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].model, "gpt-5.5");
    }

    #[test]
    fn filter_catalog_drops_benchmark_even_when_active() {
        // The registry's benchmark pool is auto-synthesized; declarations
        // against it 404. If a future registry change ever exposes a
        // benchmark row in GET /products, the fan-out must still skip it.
        let products = [
            p(&Provider::Benchmark, "gpt-bench", "active"),
            p(&Provider::Anthropic, "claude-sonnet-4-6", "active"),
        ];
        let kept = filter_catalog(&products, None);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].provider, Provider::Anthropic.as_str());
    }

    #[test]
    fn filter_catalog_narrows_to_one_provider() {
        let products = [
            p(&Provider::Anthropic, "claude-sonnet-4-6", "active"),
            p(&Provider::OpenAI, "gpt-5.5", "active"),
        ];
        let kept = filter_catalog(&products, Some(&Provider::OpenAI));
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].provider, Provider::OpenAI.as_str());
    }

    #[test]
    fn clap_parses_worker_add_with_app_name() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "worker",
            "add",
            "--app-name",
            "gm-miner-2",
            "--image-ref",
            "ghcr.io/o/m@sha256:abc",
        ])
        .unwrap();
        let Command::Worker {
            command: WorkerCommand::Add { flags },
        } = cli.command
        else {
            unreachable!("expected worker add");
        };
        assert_eq!(flags.app_name, "gm-miner-2");
        assert_eq!(flags.image_ref.as_deref(), Some("ghcr.io/o/m@sha256:abc"));
    }

    #[test]
    fn clap_leaves_the_kms_contract_unset_by_default() {
        let cli = <Cli as clap::Parser>::try_parse_from(["gmcli", "deploy"]).unwrap();
        let Command::Deploy { flags } = cli.command else {
            unreachable!("expected deploy");
        };
        assert_eq!(flags.kms_contract_id, None);
    }

    #[test]
    fn clap_parses_an_explicit_kms_contract_id() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "deploy",
            "--kms-contract-id",
            "registry-root-id",
        ])
        .unwrap();
        let Command::Deploy { flags } = cli.command else {
            unreachable!("expected deploy");
        };
        assert_eq!(flags.kms_contract_id.as_deref(), Some("registry-root-id"));
    }

    #[test]
    fn clap_rejects_empty_kms_contract_overrides() {
        let result =
            <Cli as clap::Parser>::try_parse_from(["gmcli", "deploy", "--kms-contract-id", ""]);
        assert!(result.is_err(), "deploy accepted an empty KMS contract");
    }

    #[test]
    fn clap_parses_worker_list() {
        let cli = <Cli as clap::Parser>::try_parse_from(["gmcli", "worker", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Worker {
                command: WorkerCommand::List { .. }
            }
        ));
    }

    #[test]
    fn clap_parses_worker_remove_with_positional_id() {
        let cli =
            <Cli as clap::Parser>::try_parse_from(["gmcli", "worker", "remove", "01J0C"]).unwrap();
        let Command::Worker {
            command:
                WorkerCommand::Remove {
                    worker_id,
                    keep_cvm,
                    phala_api_key,
                    ..
                },
        } = cli.command
        else {
            unreachable!("expected worker remove");
        };
        assert_eq!(worker_id, "01J0C");
        assert!(!keep_cvm, "the CVM is deleted unless --keep-cvm is passed");
        assert_eq!(phala_api_key, None);
    }

    #[test]
    fn clap_parses_worker_remove_keep_cvm() {
        let cli = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "worker",
            "remove",
            "01J0C",
            "--keep-cvm",
        ])
        .unwrap();
        let Command::Worker {
            command: WorkerCommand::Remove { keep_cvm, .. },
        } = cli.command
        else {
            unreachable!("expected worker remove");
        };
        assert!(keep_cvm);
    }

    #[test]
    fn clap_rejects_a_phala_key_alongside_keep_cvm() {
        let result = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "worker",
            "remove",
            "01J0C",
            "--keep-cvm",
            "--phala-api-key",
            "k",
        ]);
        assert!(
            result.is_err(),
            "a key for a delete that will not run is a mistake"
        );
    }

    #[test]
    fn clap_worker_remove_requires_a_worker_id() {
        let result = <Cli as clap::Parser>::try_parse_from(["gmcli", "worker", "remove"]);
        assert!(result.is_err(), "worker remove must require a worker_id");
    }

    #[test]
    fn explicit_network_resolves_flag_and_testnet_shorthand() {
        use super::Network;

        let cli =
            <Cli as clap::Parser>::try_parse_from(["gmcli", "--network", "testnet", "status"])
                .unwrap();
        assert_eq!(cli.explicit_network(), Some(Network::Testnet));

        let cli = <Cli as clap::Parser>::try_parse_from(["gmcli", "--testnet", "status"]).unwrap();
        assert_eq!(cli.explicit_network(), Some(Network::Testnet));

        let cli = <Cli as clap::Parser>::try_parse_from(["gmcli", "status"]).unwrap();
        assert_eq!(
            cli.explicit_network(),
            None,
            "no flag means: use the sticky stored selection"
        );
    }

    #[test]
    fn clap_rejects_network_and_testnet_together() {
        let result = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "--network",
            "mainnet",
            "--testnet",
            "status",
        ]);
        assert!(result.is_err(), "--network and --testnet must conflict");
    }

    #[test]
    fn clap_parses_doctor_and_gm() {
        assert!(matches!(
            <Cli as clap::Parser>::try_parse_from(["gmcli", "doctor"])
                .unwrap()
                .command,
            Command::Doctor { .. }
        ));
        assert!(matches!(
            <Cli as clap::Parser>::try_parse_from(["gmcli", "gm"])
                .unwrap()
                .command,
            Command::Gm
        ));
        // `list-products` is kept as a hidden alias that runs `status`.
        assert!(matches!(
            <Cli as clap::Parser>::try_parse_from(["gmcli", "list-products"])
                .unwrap()
                .command,
            Command::ListProducts
        ));
    }

    #[test]
    fn clap_parses_register_hotkey_both_flows() {
        // Bring-your-own: just the ss58.
        let byo = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "register-hotkey",
            "--hotkey-ss58",
            "5Grw",
        ])
        .unwrap()
        .command;
        assert!(matches!(
            byo,
            Command::RegisterHotkey {
                hotkey_ss58: Some(s),
                wallet: None,
                hotkey: None,
                yes: false,
            } if s == "5Grw"
        ));

        // Assisted: wallet + hotkey + --yes, no ss58.
        let assisted = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "register-hotkey",
            "--wallet",
            "miner",
            "--hotkey",
            "default",
            "--yes",
        ])
        .unwrap()
        .command;
        assert!(matches!(
            assisted,
            Command::RegisterHotkey {
                hotkey_ss58: None,
                wallet: Some(w),
                hotkey: Some(h),
                yes: true,
            } if w == "miner" && h == "default"
        ));
    }

    #[test]
    fn clap_parses_earnings_and_rejects_a_hotkey_arg() {
        use super::Network;

        let bare = <Cli as clap::Parser>::try_parse_from(["gmcli", "earnings"])
            .unwrap()
            .command;
        assert!(matches!(bare, Command::Earnings { yes: false }));

        let cli = <Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "--network",
            "testnet",
            "earnings",
            "--yes",
        ])
        .unwrap();
        assert_eq!(cli.explicit_network(), Some(Network::Testnet));
        assert!(matches!(cli.command, Command::Earnings { yes: true }));

        // The hotkey is derived (login token / register-hotkey), never passed.
        assert!(<Cli as clap::Parser>::try_parse_from([
            "gmcli",
            "earnings",
            "--hotkey-ss58",
            "5Grw"
        ])
        .is_err());
    }

    // ── init wizard: detect-and-skip predicates ───────────────────────────────

    mod wizard {
        use super::super::{
            has_deployed_worker, has_valid_login, hotkey_step_done, provider_keys_done,
        };
        use gm_miner_cli::config::{
            Config, HotkeyRecord, NetworkEntry, ProviderKeys, TokenEntry, WorkerRecord,
        };
        use std::collections::HashMap;

        /// A config for `testnet` carrying the given network entry.
        fn cfg_with(entry: NetworkEntry) -> Config {
            let mut networks = HashMap::new();
            networks.insert("testnet".to_owned(), entry);
            Config {
                networks,
                active_network: Some("testnet".to_owned()),
                provider_keys: None,
                phala_api_key: None,
                api_url_override: None,
                accepted_terms: None,
            }
        }

        /// A non-expired token (expiry far in the future).
        fn fresh_token() -> TokenEntry {
            TokenEntry {
                access_token: Some("tok".to_owned()),
                token_expires_at: Some("2999-01-01T00:00:00Z".to_owned()),
                refresh_token: None,
            }
        }

        #[test]
        fn login_skipped_only_with_a_fresh_token() {
            assert!(
                !has_valid_login(&Config::default()),
                "no token → must log in"
            );
            let expired = cfg_with(NetworkEntry {
                tokens: Some(TokenEntry {
                    access_token: Some("tok".to_owned()),
                    token_expires_at: Some("2000-01-01T00:00:00Z".to_owned()),
                    refresh_token: None,
                }),
                ..Default::default()
            });
            assert!(!has_valid_login(&expired), "expired token → must log in");
            let fresh = cfg_with(NetworkEntry {
                tokens: Some(fresh_token()),
                ..Default::default()
            });
            assert!(has_valid_login(&fresh), "fresh token → login step skipped");
        }

        #[test]
        fn register_skipped_when_recorded_or_logged_in() {
            assert!(
                !hotkey_step_done(&Config::default()),
                "no hotkey, no login → register step runs"
            );
            // A recorded hotkey skips register even without a login.
            let recorded = cfg_with(NetworkEntry {
                registered_hotkey: Some(HotkeyRecord {
                    ss58: "5Test".to_owned(),
                    name: None,
                    wallet_name: None,
                    verified: false,
                }),
                ..Default::default()
            });
            assert!(hotkey_step_done(&recorded));
            // A valid login alone proves on-chain registration.
            let logged_in = cfg_with(NetworkEntry {
                tokens: Some(fresh_token()),
                ..Default::default()
            });
            assert!(hotkey_step_done(&logged_in));
        }

        #[test]
        fn deploy_skip_offered_only_with_a_tracked_worker() {
            assert!(
                !has_deployed_worker(&Config::default()),
                "no workers → deploy step runs"
            );
            let deployed = cfg_with(NetworkEntry {
                workers: vec![WorkerRecord {
                    worker_id: "01J0A".to_owned(),
                    app_id: "app_01J0A".to_owned(),
                    app_name: "gm-miner-1".to_owned(),
                    node_secret: "s".to_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            });
            assert!(has_deployed_worker(&deployed));
        }

        /// A config with `provider_keys.anthropic` set to `value`.
        fn cfg_with_anthropic(value: &str) -> Config {
            Config {
                provider_keys: Some(ProviderKeys {
                    anthropic: Some(value.to_owned()),
                    openai: None,
                    google: None,
                    chutes: None,
                    ..ProviderKeys::default()
                }),
                ..Default::default()
            }
        }

        #[test]
        fn provider_keys_skipped_when_any_set() {
            assert!(
                !provider_keys_done(&Config::default()),
                "no keys → set-api-keys step runs"
            );
            assert!(provider_keys_done(&cfg_with_anthropic("sk-ant")));
            // A blank key does not count as set.
            assert!(
                !provider_keys_done(&cfg_with_anthropic("   ")),
                "whitespace key is not set"
            );
        }
    }
}
