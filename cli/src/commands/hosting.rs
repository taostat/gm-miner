//! The launch boundary. Each command selects exactly one hosting cloud.

use std::{io::Write as _, path::Path, time::Duration};

use anyhow::{bail, ensure, Context as _, Result};
use gm_miner_cli::{
    client::RegistryClient,
    config::{self, Config, NetworkEntry},
    hippius,
    hosting::{check_name, Cloud, HippiusWorker, Pending, Registration, WORKER_LIMIT},
    network::Network,
    notifications::escape_controls,
    workers::endpoint_serves_cvm,
};
use tokio::time::{timeout_at, Instant};

use super::{
    deploy::{
        cmd_deploy_subcommand, cmd_worker_add, confirmed_worker_list, deploy_args_from_flags,
        fetch_hotkey, fetch_live_workers, WorkerRegistration,
    },
    persist::ensure_fresh_token,
};
use crate::{CloudOptions, DeployFlags};

mod canary;
mod rehearsal;
pub(crate) use canary::remove_canary;
pub(crate) use rehearsal::rehearse;

pub(crate) fn phala_options(options: &CloudOptions) -> Result<()> {
    ensure!(
        options.region.is_none(),
        "--region requires --cloud hippius"
    );
    Ok(())
}

fn region(options: &CloudOptions) -> Result<String> {
    let value = options.region.as_deref().unwrap_or("FR");
    ensure!(
        value.len() == 2 && value.bytes().all(|c| c.is_ascii_alphabetic()),
        "Expected a two-letter Hippius region"
    );
    Ok(value.to_ascii_uppercase())
}

pub(crate) async fn doctor(cfg: &Config, options: &CloudOptions) -> Result<()> {
    let region = region(options)?;
    println!(
        "Hippius App Engine · {} · Small · {region} · read-only",
        cfg.active_network()
    );
    hippius::preflight(&region, None).await?;
    println!("App Engine access, image, index, placement, IPv4, quota and funding checks passed.");
    println!(
        "Live launch is disabled for regular workers. Only an explicitly approved synthetic testnet canary can launch."
    );
    Ok(())
}

pub(crate) async fn onboard(cfg: &Config, options: &CloudOptions) -> Result<()> {
    let network = selected_network(cfg)?;
    let region = region(options)?;
    let entry = cfg.active_network_entry();
    if let Some(entry) = entry.filter(|e| !e.hippius_workers.is_empty()) {
        println!("Resume a saved Hippius plan on {network}.");
        for worker in &entry.hippius_workers {
            check_name(&worker.app_name)?;
            if matches!(worker.pending, Pending::DeleteUncertain { .. }) {
                println!("Cleanup pending for {}. Repeat the original worker remove command for a read-only release check.", worker.app_name);
                continue;
            }
            println!(
                "gmcli --network {network} worker resume {}",
                worker.app_name
            );
        }
    } else {
        let command =
            if entry.is_some_and(|e| !e.workers.is_empty() || e.legacy_node_secret().is_some()) {
                "worker add"
            } else {
                "deploy"
            };
        let phala_handles = entry.map_or(0, |e| e.workers.len() * 3);
        let name = (1..=phala_handles + 1)
            .map(|i| format!("miner-hip-{i:02}"))
            .find(|name| entry.is_none_or(|e| !e.has_phala_handle(name)))
            .context("No available Hippius app name")?;
        println!("Hippius preview. No wallet, provider keys or payment needed to prepare a plan.");
        println!(
            "Set HIPPIUS_IMAGE to a pinned ghcr.io/taostat/gm-miner digest for local testing."
        );
        println!(
            "gmcli --network {network} {command} --cloud hippius --region {region} --app-name {name} \
             --prepare-only --image-ref \"$HIPPIUS_IMAGE\" --secret-name OPENAI_API_KEY"
        );
    }
    doctor(cfg, options).await
}

pub(crate) async fn deploy(
    cfg: Config,
    flags: DeployFlags,
    registration: Registration,
) -> Result<()> {
    match flags.hosting.cloud {
        Cloud::Phala => {
            phala_options(&flags.hosting)?;
            ensure!(
                !flags.prepare_only && flags.launch_canary.is_none(),
                "--prepare-only requires --cloud hippius, as does --launch-canary"
            );
            if let Some(entry) = cfg.active_network_entry() {
                entry.check_phala_handle(&flags.app_name)?;
            }
            let cfg = ensure_fresh_token(cfg).await?;
            let args = deploy_args_from_flags(flags);
            match registration {
                Registration::First => {
                    cmd_deploy_subcommand(cfg, args, WorkerRegistration::First).await
                }
                Registration::Add => cmd_worker_add(cfg, args).await,
            }
        }
        Cloud::Hippius => hippius_deploy(cfg, flags, registration).await,
    }
}

async fn hippius_deploy(cfg: Config, flags: DeployFlags, registration: Registration) -> Result<()> {
    check_name(&flags.app_name)?;
    let region = region(&flags.hosting)?;
    ensure!(
        flags.phala_api_key.is_none()
            && flags.kms_contract_id.is_none()
            && flags.version.is_none()
            && flags.image_repo.is_none()
            && flags.repo_root.is_none(),
        "Hippius requires a pinned candidate image. Phala credentials, KMS, version selection and image builds are unsupported"
    );
    if let Some(entry) = cfg.active_network_entry() {
        ensure!(
            entry.hippius_worker(&flags.app_name).is_none(),
            "Hippius plan exists. Use gmcli worker resume {}",
            flags.app_name
        );
        ensure!(
            entry.worker_by_app_name(&flags.app_name).is_none(),
            "This name belongs to a Phala worker. Choose a different --app-name"
        );
    }
    if flags.prepare_only {
        let network = selected_network(&cfg)?;
        let image = flags.image_ref.context(
            "--prepare-only requires --image-ref ghcr.io/taostat/gm-miner@sha256:<digest>",
        )?;
        let worker = HippiusWorker::prepare(
            network,
            flags.app_name,
            region,
            registration,
            image,
            flags.secret_names,
        )?;
        let compose = worker.compose(network)?;
        let name = worker.app_name.clone();
        let digest = worker.compose_sha256.clone();
        update_network(network, |entry| entry.reserve_hippius(worker))?;
        println!("Saved local Hippius plan {name} on {network}. No VM launched or registered. Resume with gmcli worker resume {name}.");
        println!("Compose SHA-256 {digest}");
        if let Some(dir) = flags.dist_dir {
            export_compose(&dir, &compose)?;
        }
        return Ok(());
    }

    if flags.launch_canary.is_some() {
        return launch_canary(cfg, flags, registration, region).await;
    }
    hippius::preflight(&region, Some(&flags.app_name)).await?;
    // An offline plan neither creates a VM nor reserves a registry slot.
    let pending = cfg.active_network_entry().map_or(0, |e| {
        e.hippius_workers
            .iter()
            .filter(|w| w.vm_id().is_some())
            .count()
    });
    let mut client = RegistryClient::new(ensure_fresh_token(cfg).await?);
    client.preflight_auth().await?;
    let live = fetch_live_workers(&mut client).await?;
    check_capacity(registration, live.len(), pending)?;
    bail!("Preflight passed. Hippius launch and registration are disabled for regular workers. Use --prepare-only for a local plan")
}

async fn launch_canary(
    cfg: Config,
    flags: DeployFlags,
    registration: Registration,
    region: String,
) -> Result<()> {
    ensure!(
        selected_network(&cfg)? == Network::Testnet && flags.yes && flags.dist_dir.is_none(),
        "Canary requires testnet, --yes and no staging directory"
    );
    let registry = cfg.credential_registry_url();
    // The local rehearsal uses an ephemeral in-process registry on IPv4 loopback.
    let local = registry
        .strip_prefix("http://127.0.0.1:")
        .and_then(|port| port.parse::<u16>().ok())
        .is_some_and(|port| port != 0 && registry == format!("http://127.0.0.1:{port}"));
    ensure!(
        cfg.api_url() == registry && (registry == Network::Testnet.default_registry_url() || local),
        "Canary requires the testnet registry for both login and worker checks"
    );
    let image = flags.image_ref.context("Missing image")?;
    let scope = hippius::canary::scope(&image)?;
    ensure!(
        flags.launch_canary.as_ref() == Some(&scope.project),
        "Confirm HIPPIUS_PROJECT with --launch-canary"
    );
    let mut worker = HippiusWorker::prepare(
        Network::Testnet,
        flags.app_name,
        region,
        registration,
        image,
        vec!["OPENAI_API_KEY".into()],
    )?
    .into_canary(scope)?;
    let mut client = RegistryClient::new(ensure_fresh_token(cfg).await?);
    client.preflight_auth().await?;
    let live = fetch_live_workers(&mut client).await?.len();
    let session = hippius::canary::Session::open(&worker).await?;
    let vm = session
        .create(
            &worker,
            || {
                update_network(Network::Testnet, |entry| {
                    let pending = entry
                        .hippius_workers
                        .iter()
                        .filter(|w| w.canary.is_some() || w.vm_id().is_some())
                        .count();
                    check_capacity(registration, live, pending)?;
                    entry.reserve_hippius(worker.clone())
                })
            },
            || update_network(Network::Testnet, |entry| clear_unsubmitted(entry, &worker)),
        )
        .await?;
    // The returned ID is a recovery handle, not evidence about the guest.
    link_canary(&worker, &vm).with_context(|| {
        format!("Billable canary {vm} could not be saved. Check Apps and resume with --vm-id {vm}")
    })?;
    worker.bind(&vm)?;
    println!(
        "Linked billable canary {vm}. Recover with worker resume {} --provision-canary",
        worker.app_name
    );
    canary::provision(&session, &worker, &vm).await
}

fn clear_unsubmitted(entry: &mut NetworkEntry, reserved: &HippiusWorker) -> Result<()> {
    ensure!(reserved.canary.is_some() && reserved.pending == Pending::Prepared);
    let index = entry
        .hippius_workers
        .iter()
        .position(|w| w == reserved)
        .context("Canary reservation changed")?;
    entry.hippius_workers.remove(index);
    Ok(())
}

fn link_canary(worker: &HippiusWorker, vm: &str) -> Result<()> {
    update_network(Network::Testnet, |entry| {
        canary::exact_record(entry, worker, vm)?;
        entry.bind_hippius(&worker.app_name, &worker.compose_sha256, vm)
    })
}

#[derive(clap::Args)]
pub(crate) struct CanaryExports {
    /// Write unapproved public identity fields to a new absolute path. Contains no credentials.
    #[arg(long)]
    canary_candidate: Option<std::path::PathBuf>,
    /// Write a new private synthetic gateway fixture to an absolute path.
    #[arg(long, conflicts_with = "canary_candidate")]
    gateway_fixture: Option<std::path::PathBuf>,
}

async fn resume_canary(
    worker: &HippiusWorker,
    requested: Option<&str>,
    provision: bool,
    wait_ip: bool,
    exports: &CanaryExports,
) -> Result<()> {
    let session = hippius::canary::Session::open(worker).await?;
    let vm = session.resolve(worker, requested).await?;
    link_canary(worker, &vm)?;
    let mut linked = worker.clone();
    linked.bind(&vm)?;
    if let Some(output) = &exports.canary_candidate {
        hippius::canary::export_candidate(&linked, output)?;
    }
    if let Some(output) = &exports.gateway_fixture {
        hippius::canary::export_fixture(&linked, output)?;
    }
    println!("Linked testnet canary {vm}. No new launch.");
    if provision {
        canary::provision(&session, &linked, &vm).await?;
    } else {
        println!(
            "{} · no secrets sent",
            session.report(&linked, &vm, wait_ip).await?
        );
    }
    Ok(())
}

fn check_capacity(registration: Registration, live: usize, pending: usize) -> Result<()> {
    ensure!(
        live + pending < WORKER_LIMIT,
        "Worker limit of {WORKER_LIMIT} reached"
    );
    match registration {
        Registration::First => ensure!(
            live == 0,
            "A live primary exists. Use gmcli worker add --cloud hippius to preserve it"
        ),
        Registration::Add => ensure!(
            live > 0,
            "No live primary. Set up worker #1 before adding capacity"
        ),
    }
    Ok(())
}

fn selected_network(cfg: &Config) -> Result<Network> {
    let net = cfg.resolved_network();
    ensure!(
        net.as_str() == cfg.active_network(),
        "Invalid stored network. Specify --network testnet or --network mainnet"
    );
    Ok(net)
}

fn update_network(
    network: Network,
    edit: impl FnOnce(&mut NetworkEntry) -> Result<()>,
) -> Result<()> {
    config::with_config_lock(|| {
        let mut cfg = config::load()?;
        edit(cfg.networks.entry(network.to_string()).or_default())?;
        config::save(&cfg)
    })
}

fn export_compose(dir: &Path, compose: &str) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("hippius-compose.yaml");
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(compose.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(&path)
        .context("Cannot export candidate. Use a fresh --dist-dir with worker resume")?;
    println!("Exported unapproved Compose to {}", path.display());
    Ok(())
}

pub(crate) async fn resume(
    cfg: &Config,
    name: &str,
    vm_id: Option<&str>,
    dir: Option<&Path>,
    wait_ip: bool,
    provision_canary: bool,
    exports: &CanaryExports,
) -> Result<()> {
    let network = selected_network(cfg)?;
    let worker = cfg
        .active_network_entry()
        .and_then(|entry| entry.hippius_worker(name))
        .filter(|w| w.app_name == name)
        .context("No Hippius plan with this name on the selected network")?;
    ensure!(!matches!(worker.pending, Pending::DeleteUncertain {..}), "Canary cleanup pending. Repeat the original worker remove command for a read-only release check");
    let compose = worker.compose(network)?;
    println!(
        "Hippius {name} · {network} · Compose SHA-256 {}",
        worker.compose_sha256
    );
    if let Some(dir) = dir {
        export_compose(dir, &compose)?;
    }
    if worker.canary.is_some() {
        return resume_canary(worker, vm_id, provision_canary, wait_ip, exports).await;
    }
    ensure!(
        !provision_canary
            && exports.canary_candidate.is_none()
            && exports.gateway_fixture.is_none(),
        "Provisioning and canary exports require a native testnet canary"
    );
    let Some(id) = vm_id.or(worker.vm_id()) else {
        ensure!(!wait_ip, "Waiting for IPv4 requires a linked VM or --vm-id");
        println!("Prepared locally. No VM linked. To inspect an existing app, pass --vm-id. No launch or secret delivery attempted.");
        return Ok(());
    };
    ensure!(
        worker.vm_id().is_none_or(|tracked| tracked == id),
        "Refusing to replace a tracked Hippius VM ID"
    );
    let app = hippius::match_app(id, worker).await?;
    // Protect the owner key from removal even if the runtime check stalls or fails.
    if worker.vm_id().is_none() {
        update_network(network, |entry| {
            entry.bind_hippius(name, &worker.compose_sha256, id)
        })?;
    }
    if wait_ip {
        println!("Checking the dedicated IPv4 assignment for VM {id}...");
        app.wait_for_ipv4().await?;
        println!("Dedicated IPv4 applied. Guest connectivity remains unverified.");
    }
    match app.runtime_report().await {
        Ok(state) => println!(
            "VM {id} · {state}. Fresh attestation required before provisioning. No secrets sent."
        ),
        Err(error) => eprintln!(
            "VM {id} linked, health unverified. Runtime check failed. {error}. \
             No secrets sent. Retry with gmcli worker resume {name}."
        ),
    }
    Ok(())
}

pub(crate) async fn list_plans(cfg: &Config, refresh: bool) {
    // Bound the entire status pass so an unavailable hipc cannot block the
    // registry listing for one timeout per VM. No cached evidence is trusted.
    let deadline = Instant::now() + Duration::from_secs(10);
    if let Some(entry) = cfg.active_network_entry() {
        for worker in &entry.hippius_workers {
            let state = match &worker.pending {
                Pending::Prepared if worker.canary.is_some() => {
                    "launch unconfirmed · resume before any further action".to_owned()
                }
                Pending::Prepared => "prepared locally".to_owned(),
                Pending::DeleteUncertain { vm_id } => {
                    println!("{} · {} · Hippius · {vm_id} · cleanup unconfirmed. Repeat the original worker remove command to check release. Do not issue another VM delete.", worker.app_name, cfg.active_network());
                    continue;
                }
                Pending::VerifyGuest { vm_id } | Pending::ProvisionUncertain { vm_id, .. }
                    if refresh && Instant::now() < deadline =>
                {
                    let inspect = hippius::inspect(vm_id, worker);
                    match timeout_at(deadline, inspect).await {
                        Ok(Ok(hint)) => format!("{hint} · needs fresh verification"),
                        _ => "VM check failed · needs fresh verification".to_owned(),
                    }
                }
                Pending::ProvisionUncertain { .. } => {
                    "delivery uncertain · do not repeat push-secrets".to_owned()
                }
                Pending::VerifyGuest { .. } => {
                    "health unchecked · needs fresh verification".to_owned()
                }
            };
            println!(
                "{} · {} · Hippius AMD SEV-SNP · {} · {} · {state} · gmcli worker resume {}",
                worker.app_name,
                cfg.active_network(),
                worker.region,
                worker.vm_id().unwrap_or("no VM"),
                worker.app_name
            );
        }
    }
}

pub(crate) async fn list_local(cfg: &Config) {
    let Some(entry) = cfg
        .active_network_entry()
        .filter(|e| !e.workers.is_empty() || !e.hippius_workers.is_empty())
    else {
        println!("No locally tracked workers on {}.", cfg.active_network());
        return;
    };
    for w in &entry.workers {
        let status = if w.worker_id.is_empty() {
            "registration pending"
        } else {
            "registered locally, health unchecked"
        };
        println!(
            "{} · {} · Phala Intel TDX · {} · {status}",
            w.app_name,
            cfg.active_network(),
            w.app_id
        );
    }
    list_plans(cfg, false).await;
}

pub(crate) async fn reconcile(cfg: Config, archive_for: Option<&str>) -> Result<()> {
    let network = selected_network(&cfg)?;
    let mut client = RegistryClient::new(cfg);
    let hotkey = fetch_hotkey(&mut client).await?;
    ensure!(
        !hotkey.is_empty()
            && hotkey.bytes().all(|c| c.is_ascii_alphanumeric())
            && archive_for.is_none_or(|expected| expected == hotkey)
            && client
                .config
                .registered_hotkey()
                .is_none_or(|h| h.ss58 == hotkey)
            && client.config.token_hotkey().is_none_or(|h| h == hotkey),
        "Hotkey mismatch. Check the network and login before reconciling"
    );
    let live = confirmed_worker_list(&mut client, &hotkey).await?.workers;
    let snapshot = client
        .config
        .active_network_entry()
        .context("No local worker config")?;
    // A CVM may have been re-registered with a new worker ID. Protect both handles.
    let stale = |worker: &config::WorkerRecord| {
        !worker.worker_id.is_empty()
            && !worker.app_id.trim().is_empty()
            && !live.iter().any(|w| {
                w.worker_id == worker.worker_id || endpoint_serves_cvm(&w.endpoint, &worker.app_id)
            })
    };
    let mut count = 0;
    for worker in snapshot.workers.iter().filter(|w| stale(w)) {
        println!(
            "{} · {} · absent from the live roster for {hotkey} on {network}",
            escape_controls(&worker.app_name),
            escape_controls(&worker.worker_id)
        );
        count += 1;
    }
    if count == 0 {
        println!("No stale Phala records to archive for {hotkey} on {network}.");
        return Ok(());
    }
    println!("The CVMs may still be running and billed. Check Phala separately.");
    if archive_for.is_none() {
        println!("Preview only. To archive these records locally, run gmcli --network {network} worker reconcile --archive-stale {hotkey}");
        return Ok(());
    }
    update_network(network, |entry| {
        ensure!(
            entry.workers == snapshot.workers
                && entry.registered_hotkey == snapshot.registered_hotkey
                && entry.api_url == snapshot.api_url
                && entry
                    .tokens
                    .as_ref()
                    .and_then(|t| t.access_token.as_deref())
                    == snapshot
                        .tokens
                        .as_ref()
                        .and_then(|t| t.access_token.as_deref()),
            "Worker records or login changed. Run gmcli worker reconcile again"
        );
        entry
            .archived_phala_workers
            .entry(hotkey)
            .or_default()
            .extend(entry.workers.extract_if(.., |worker| stale(worker)));
        Ok(())
    })?;
    println!(
        "Archived {count} local Phala record(s) with their keys. No cloud or registry changes."
    );
    Ok(())
}

/// Only unlinked local plans can be discarded. A linked VM's owner key is irreplaceable.
pub(crate) fn remove_local(cfg: &Config, id: &str, keep_cvm: bool) -> Result<bool> {
    let Some(worker) = cfg
        .active_network_entry()
        .and_then(|entry| entry.hippius_worker(id))
    else {
        return Ok(false);
    };
    ensure!(
        worker.canary.is_none(),
        "Preserve the canary owner key until cloud cleanup is confirmed"
    );
    ensure!(worker.vm_id().is_none(), "Hippius VM is linked. Cloud deletion is disabled. Preserve the owner key and check gmcli worker resume");
    ensure!(keep_cvm, "Unlinked Hippius plan. To permanently discard only the local plan and keys, use gmcli worker remove {id} --keep-cvm");
    update_network(selected_network(cfg)?, |entry| {
        let index = entry
            .hippius_workers
            .iter()
            .position(|w| {
                w.app_name == id
                    && w.compose_sha256 == worker.compose_sha256
                    && w.vm_id().is_none()
                    && w.canary.is_none()
            })
            .context("Hippius plan changed. Nothing removed")?;
        entry.hippius_workers.remove(index);
        Ok(())
    })?;
    println!("Removed unlinked Hippius plan {id}. No cloud or registry changes.");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_submission_cleanup_is_limited_to_the_exact_unlinked_reservation() -> Result<()> {
        let reserved = HippiusWorker::prepare(
            Network::Testnet,
            "canary".into(),
            "NL".into(),
            Registration::First,
            format!("ghcr.io/taostat/gm-miner@sha256:{}", "a".repeat(64)),
            vec!["OPENAI_API_KEY".into()],
        )?
        .into_canary(gm_miner_cli::hosting::CanaryScope {
            account: "account".into(),
            project: "project".into(),
        })?;
        let mut entry = NetworkEntry::default();
        entry.reserve_hippius(reserved.clone())?;
        let mut stale = reserved.clone();
        stale.region = "FR".into();
        ensure!(clear_unsubmitted(&mut entry, &stale).is_err());
        clear_unsubmitted(&mut entry, &reserved)?;
        entry.reserve_hippius(reserved.clone())?;
        entry.bind_hippius(&reserved.app_name, &reserved.compose_sha256, "vm-1")?;
        ensure!(clear_unsubmitted(&mut entry, &reserved).is_err());
        ensure!(
            entry
                .hippius_worker("canary")
                .and_then(HippiusWorker::vm_id)
                == Some("vm-1")
        );
        Ok(())
    }

    #[test]
    fn no_primary_replacement_or_double_booking() {
        assert!(check_capacity(Registration::First, 0, 0).is_ok());
        assert!(check_capacity(Registration::First, 1, 0).is_err());
        assert!(check_capacity(Registration::Add, 0, 1).is_err());
        assert!(check_capacity(Registration::Add, 14, 1).is_ok());
        assert!(check_capacity(Registration::Add, 15, 1).is_err());
    }
}
