use std::fs::File;

use anyhow::{ensure, Context as _, Result};
use gm_miner_cli::{
    config::{self, Config, NetworkEntry},
    hippius::canary::Session,
    hosting::{check_name, HippiusWorker, Pending},
    network::Network,
};

use super::{selected_network, update_network};

// Serialize remote writes for this canary without holding the shared config lock over I/O.
fn write_lock(name: &str) -> Result<File> {
    check_name(name)?;
    let path = config::config_path().with_file_name(format!(".canary-{name}.lock"));
    let file = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    file.try_lock()
        .context("Another operation is in progress on this canary")?;
    Ok(file)
}

pub(super) fn exact_record(
    entry: &NetworkEntry,
    worker: &HippiusWorker,
    vm: &str,
) -> Result<usize> {
    let name = &worker.app_name;
    let mut matching = entry
        .hippius_workers
        .iter()
        .enumerate()
        .filter(|(_, other)| {
            other.app_name == *name
                || other.app_name == vm
                || other.vm_id().is_some_and(|id| id == vm || id == name)
                || other.owner_public_hex == worker.owner_public_hex
                || other.compose_sha256 == worker.compose_sha256
        });
    let (index, current) = matching.next().context("Canary no longer tracked")?;
    ensure!(
        worker.canary.is_some()
            && worker.vm_id().is_none_or(|id| id == vm)
            && !entry.has_phala_handle(name)
            && !entry.has_phala_handle(vm)
            && current == worker
            && matching.next().is_none(),
        "Canary changed or conflicts with another worker"
    );
    Ok(index)
}

fn checkpoint(worker: &mut HippiusWorker, vm: &str, pending: Pending) -> Result<()> {
    update_network(Network::Testnet, |entry| {
        let index = exact_record(entry, worker, vm)?;
        entry.hippius_workers[index].pending = pending.clone();
        Ok(())
    })?;
    worker.pending = pending;
    Ok(())
}

pub(super) async fn provision(session: &Session, worker: &HippiusWorker, vm: &str) -> Result<()> {
    let _guard = write_lock(&worker.app_name)?;
    let mut current = worker.clone();
    let guest = session
        .provision(worker, vm, |pushed_spki| {
            checkpoint(
                &mut current,
                vm,
                Pending::ProvisionUncertain {
                    vm_id: vm.into(),
                    pushed_spki: pushed_spki.map(str::to_owned),
                },
            )
        })
        .await?;
    update_network(Network::Testnet, |entry| {
        let index = exact_record(entry, &current, vm)?;
        let saved = &mut entry.hippius_workers[index];
        saved.pending = Pending::VerifyGuest { vm_id: vm.into() };
        saved.verified_guest = Some(guest);
        Ok(())
    })?;
    println!(
        "Verified running canary {vm}. Independent registry and gateway verification required."
    );
    Ok(())
}

pub(crate) async fn remove_canary(cfg: &Config, name: &str, vm: &str) -> Result<()> {
    ensure!(
        selected_network(cfg)? == Network::Testnet,
        "Expected testnet"
    );
    let entry = cfg
        .active_network_entry()
        .context("Missing testnet config")?;
    let worker = entry
        .hippius_worker(name)
        .filter(|w| w.app_name == name && w.vm_id() == Some(vm))
        .context("Confirm the linked testnet canary by its exact app name and VM ID")?;
    exact_record(entry, worker, vm)?;
    let _guard = write_lock(name)?;
    let session = Session::open(worker).await?;
    let mut current = worker.clone();
    let hint = format!("Cleanup unconfirmed for {vm}. Billing may continue. Repeat the same worker remove command for a read-only release check. Do not retry VM deletion");
    if !matches!(worker.pending, Pending::DeleteUncertain { .. }) {
        let result = session
            .delete(worker, || {
                checkpoint(
                    &mut current,
                    vm,
                    Pending::DeleteUncertain { vm_id: vm.into() },
                )
            })
            .await;
        if matches!(current.pending, Pending::DeleteUncertain { .. }) {
            result.context(hint.clone())?;
        } else {
            result.context("Preflight failed. No delete attempted")?;
        }
    }
    session.confirm_release(&current).await.context(hint)?;
    update_network(Network::Testnet, |entry| {
        let index = exact_record(entry, &current, vm)?;
        entry.hippius_workers.remove(index);
        Ok(())
    })?;
    println!("Confirmed VM {vm} decommissioned and IPv4 released. Removed local canary {name}. Check Compute Usage separately for billing.");
    Ok(())
}
