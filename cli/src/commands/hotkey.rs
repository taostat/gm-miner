//! `gmcli register-hotkey` — record the hotkey the miner serves under.

use std::{future::Future, pin::Pin};

use anyhow::{bail, Context as _, Result};

use gm_miner_cli::{
    btcli::{BtcliBridge, RealBtcli, Registration},
    config::{Config, HotkeyRecord},
    dependency::{ensure_dependency, BTCLI},
    network::Network,
    register_hotkey::ByoOutcome,
};

use crate::commands::persist::persist_registered_hotkey;

type RegistrationFuture = Pin<Box<dyn Future<Output = Result<Registration>>>>;

struct AssistedDeps<L, C, Q, P> {
    hotkey_lookup: L,
    registration_reader: C,
    prompt: Q,
    persist: P,
}

impl<L, C, Q, P> AssistedDeps<L, C, Q, P> {
    fn new(hotkey_lookup: L, registration_reader: C, prompt: Q, persist: P) -> Self {
        Self {
            hotkey_lookup,
            registration_reader,
            prompt,
            persist,
        }
    }
}

type ProductionAssistedDeps = AssistedDeps<
    fn(&str, &str) -> Result<Option<String>>,
    fn(Network, String) -> RegistrationFuture,
    fn(&str, bool) -> Result<Option<String>>,
    fn(&str, HotkeyRecord) -> Result<()>,
>;

impl ProductionAssistedDeps {
    fn production() -> Self {
        Self::new(
            production_hotkey_lookup,
            production_registration_reader,
            gm_miner_cli::wizard::prompt_line,
            persist_registered_hotkey,
        )
    }
}

fn production_hotkey_lookup(wallet: &str, hotkey: &str) -> Result<Option<String>> {
    RealBtcli.hotkey_ss58(wallet, hotkey)
}

fn production_registration_reader(network: Network, ss58: String) -> RegistrationFuture {
    Box::pin(async move { gm_miner_cli::chain::registration_of(network, &ss58).await })
}

/// `gmcli register-hotkey` — record the hotkey the miner serves under.
///
/// Dispatches on `--hotkey-ss58`: present means bring-your-own (just record,
/// verify directly on-chain); absent means the
/// assisted btcli flow (offer to install btcli, resolve the local hotkey, and
/// print the register command for the operator when needed).
/// Either way the resulting [`HotkeyRecord`] is persisted to the active
/// network's config so login/deploy/doctor/earnings can reference it.
pub(crate) async fn cmd_register_hotkey(
    cfg: &Config,
    hotkey_ss58: Option<String>,
    wallet: Option<String>,
    hotkey: Option<String>,
    yes: bool,
) -> Result<()> {
    let network = cfg.resolved_network();
    match hotkey_ss58 {
        Some(ss58) => register_hotkey_byo(network, &ss58, None).await,
        None => register_hotkey_assisted(network, wallet, hotkey, yes).await,
    }
}

/// Bring-your-own: record an ss58 the operator registered elsewhere. Verifies
/// with a direct Substrate read; btcli is never consulted.
async fn register_hotkey_byo(
    network: Network,
    ss58: &str,
    assisted_names: Option<(&str, &str)>,
) -> Result<()> {
    register_hotkey_byo_with(
        network,
        ss58,
        assisted_names,
        ProductionAssistedDeps::production(),
    )
    .await
}

async fn register_hotkey_byo_with<L, C, Q, P, CFut>(
    network: Network,
    ss58: &str,
    assisted_names: Option<(&str, &str)>,
    deps: AssistedDeps<L, C, Q, P>,
) -> Result<()>
where
    L: Fn(&str, &str) -> Result<Option<String>>,
    C: Fn(Network, String) -> CFut,
    CFut: Future<Output = Result<Registration>>,
    Q: Fn(&str, bool) -> Result<Option<String>>,
    P: Fn(&str, HotkeyRecord) -> Result<()>,
{
    let registration = (deps.registration_reader)(network, ss58.trim().to_owned()).await?;
    let outcome = gm_miner_cli::register_hotkey::record_byo(registration, network, ss58)?;
    let outcome = if let Some((wallet, hotkey)) = assisted_names {
        with_assisted_names(outcome, wallet, hotkey)
    } else {
        outcome
    };

    (deps.persist)(network.as_str(), outcome.record.clone())
        .context("persist registered hotkey")?;

    println!("Recorded hotkey {} for {network}.", outcome.record.ss58);
    println!("{}", outcome.note);
    println!("Next: `gmcli deploy` to launch a worker under this hotkey.");
    Ok(())
}

/// Assisted: resolve a local btcli hotkey and verify it. The only flow that
/// needs btcli up front — so it (and only it) runs [`ensure_dependency`] for it.
async fn register_hotkey_assisted(
    network: Network,
    wallet: Option<String>,
    hotkey: Option<String>,
    yes: bool,
) -> Result<()> {
    let (wallet, hotkey) = require_wallet_and_hotkey(wallet, hotkey)?;
    ensure_dependency(&BTCLI, yes)?;

    register_hotkey_assisted_with(
        network,
        wallet,
        hotkey,
        yes,
        ProductionAssistedDeps::production(),
    )
    .await
}

async fn register_hotkey_assisted_with<L, C, Q, P, CFut>(
    network: Network,
    wallet: String,
    hotkey: String,
    yes: bool,
    deps: AssistedDeps<L, C, Q, P>,
) -> Result<()>
where
    L: Fn(&str, &str) -> Result<Option<String>>,
    C: Fn(Network, String) -> CFut,
    CFut: Future<Output = Result<Registration>>,
    Q: Fn(&str, bool) -> Result<Option<String>>,
    P: Fn(&str, HotkeyRecord) -> Result<()>,
{
    // Resolve the ss58 up front — it is both proof the local wallet/hotkey
    // exists and the address we verify. If the hotkey is not local, or is local
    // but not registered on the subnet, we hand the btcli register command to
    // the operator. gmcli never shells out to key-generation or signing
    // commands — those stay with the operator.
    let Some(ss58) = (deps.hotkey_lookup)(&wallet, &hotkey)? else {
        let register_command = btcli_register_command(network, &wallet, &hotkey);
        println!(
            "Hotkey `{hotkey}` not found under wallet `{wallet}`.\n\
             Run these commands in your terminal, then paste the ss58 below:\n\
             \n\
               btcli wallet new-hotkey --wallet.name {wallet} --wallet.hotkey {hotkey}\n\
               {register_command}\n"
        );
        let Some(ss58) = (deps.prompt)(
            "Hotkey ss58 address (from `btcli wallet list` after the above):",
            yes,
        )?
        else {
            bail!(
                "No ss58 provided. Run the commands above, then re-run \
                 `gmcli register-hotkey --wallet {wallet} --hotkey {hotkey}`."
            );
        };
        // Verify the supplied address directly on-chain and record it.
        return register_hotkey_byo_with(network, &ss58, Some((&wallet, &hotkey)), deps).await;
    };

    if let Registration::Registered { uid } =
        (deps.registration_reader)(network, ss58.clone()).await?
    {
        return persist_already_registered_with(
            network,
            (&wallet, &hotkey),
            &ss58,
            uid,
            &deps.persist,
        );
    }

    let register_command = btcli_register_command(network, &wallet, &hotkey);
    println!(
        "{wallet}/{hotkey} ({ss58}) is not registered on {network} (netuid {}).\n\
         Run this command in your terminal:\n\
         \n\
           {register_command}\n\
         \n\
         Then re-run `gmcli register-hotkey --wallet {wallet} --hotkey {hotkey}` to verify \
         and record it.",
        network.netuid()
    );
    Ok(())
}

fn btcli_register_command(network: Network, wallet: &str, hotkey: &str) -> String {
    let netuid = network.netuid();
    let chain = gm_miner_cli::btcli::btcli_network(network);
    format!(
        "btcli subnet register --wallet.name {wallet} --wallet.hotkey {hotkey} \
         --netuid {netuid} --network {chain}"
    )
}

/// Keep the local wallet and hotkey names when an assisted flow verifies an
/// ss58 the operator pasted after creating and registering it.
fn with_assisted_names(mut outcome: ByoOutcome, wallet: &str, hotkey: &str) -> ByoOutcome {
    outcome.record = HotkeyRecord {
        name: Some(hotkey.to_owned()),
        wallet_name: Some(wallet.to_owned()),
        ..outcome.record
    };
    outcome
}

/// Both `--wallet` and `--hotkey` are required for the assisted flow; a missing
/// one points the operator at the bring-your-own escape hatch.
fn require_wallet_and_hotkey(
    wallet: Option<String>,
    hotkey: Option<String>,
) -> Result<(String, String)> {
    match (wallet, hotkey) {
        (Some(w), Some(h)) => Ok((w, h)),
        _ => bail!(
            "to register a new hotkey, pass both `--wallet <coldkey>` and `--hotkey <name>`.\n  \
             list your btcli wallets with: btcli wallet list\n  \
             already registered elsewhere? pass `--hotkey-ss58 <addr>` instead."
        ),
    }
}

/// Idempotent assisted path: the hotkey is already on the subnet, so record it
/// and exit 0 without spending TAO.
fn persist_already_registered_with<P>(
    network: Network,
    names: (&str, &str),
    ss58: &str,
    uid: u64,
    persist: &P,
) -> Result<()>
where
    P: Fn(&str, HotkeyRecord) -> Result<()>,
{
    let (wallet, hotkey) = names;
    let outcome =
        gm_miner_cli::register_hotkey::record_byo(Registration::Registered { uid }, network, ss58)?;
    let record = with_assisted_names(outcome, wallet, hotkey).record;
    persist(network.as_str(), record).context("persist registered hotkey")?;
    println!(
        "{wallet}/{hotkey} ({ss58}) is already registered on {network} — uid {uid}. \
         Nothing to do."
    );
    Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test assertions")]
mod tests {
    use std::{future::ready, sync::Mutex};

    use super::{register_hotkey_assisted_with, AssistedDeps};
    use gm_miner_cli::{btcli::Registration, config::HotkeyRecord, network::Network};

    const VALID_SS58: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

    #[tokio::test]
    async fn assisted_missing_local_hotkey_persists_names_after_pasted_ss58_verification() {
        let persisted = Mutex::new(None);
        let lookup_calls = Mutex::new(0);
        let prompt_calls = Mutex::new(0);

        register_hotkey_assisted_with(
            Network::Testnet,
            "coldkey-prod".to_owned(),
            "miner".to_owned(),
            false,
            AssistedDeps::new(
                |_: &str, _: &str| {
                    *lookup_calls.lock().unwrap() += 1;
                    Ok(None)
                },
                |network: Network, ss58: String| {
                    assert_eq!(network, Network::Testnet);
                    assert_eq!(ss58, VALID_SS58);
                    ready(Ok(Registration::Registered { uid: 42 }))
                },
                |question: &str, assume_yes: bool| {
                    assert!(question.contains("Hotkey ss58 address"));
                    assert!(!assume_yes);
                    *prompt_calls.lock().unwrap() += 1;
                    Ok(Some(VALID_SS58.to_owned()))
                },
                |network: &str, record: HotkeyRecord| {
                    assert_eq!(network, "testnet");
                    *persisted.lock().unwrap() = Some(record);
                    Ok(())
                },
            ),
        )
        .await
        .unwrap();

        assert_eq!(*lookup_calls.lock().unwrap(), 1);
        assert_eq!(*prompt_calls.lock().unwrap(), 1);
        let saved = persisted.lock().unwrap().clone().unwrap();
        assert_eq!(saved.ss58, VALID_SS58);
        assert_eq!(saved.name.as_deref(), Some("miner"));
        assert_eq!(saved.wallet_name.as_deref(), Some("coldkey-prod"));
        assert!(saved.verified);
    }
}
