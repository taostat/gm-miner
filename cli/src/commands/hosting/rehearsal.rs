use std::{
    fs::File,
    io::{Read, Write},
    net::Ipv4Addr,
    path::Path,
};

use anyhow::{anyhow, ensure, Context as _, Result};
use chrono::{DateTime, Utc};
use gm_miner_cli::{
    config::{self, Config, NetworkEntry},
    hippius::{confirms_region, Allocation},
    hosting::{check_name, HippiusWorker, Pending},
    network::Network,
};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::selected_network;

mod lifecycle;
use lifecycle::{Event, Stage};

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Intent {
    account: String,
    project: String,
    network: String,
    name: String,
    region: String,
    owner_public_hex: String,
    compose_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
enum Phase {
    CreateUncertain,
    Recovered {
        vm_id: String,
        address: Option<Ipv4Addr>,
        #[serde(default)]
        stage: Stage,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rehearsal {
    intent: Intent,
    state: Phase,
    challenge: String,
    issued_at: i64,
}

// These fixtures model the evidence needed for a decision. They have no live hipc adapter.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    account: String,
    project: String,
    challenge: String,
    observed_at: i64,
    complete: bool,
    apps: Vec<App>,
    detail: Option<Detail>,
    event: Option<Event>,
    allocation: Option<Allocation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct App {
    account: String,
    project: String,
    name: String,
    placed_region: Option<String>,
    region: Option<String>,
    vm_id: String,
    owner_public_hex: String,
    compose_sha256: String,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Detail {
    Wrapped {
        app: App,
        compose: String,
    },
    AppGet {
        vm_id: String,
        name: String,
        placed_region: Option<String>,
        region: Option<String>,
        compose_sha256: String,
        compose: String,
        public_ip: Option<Ipv4Addr>,
    },
}

impl Detail {
    fn vm_id(&self) -> &str {
        match self {
            Self::Wrapped { app, .. } => &app.vm_id,
            Self::AppGet { vm_id, .. } => vm_id,
        }
    }

    fn matches(&self, listed: &App, expected: &str, planned_region: &str) -> Result<bool> {
        Ok(match self {
            Self::Wrapped { app, compose } => {
                app.account == listed.account
                    && app.project == listed.project
                    && app.name == listed.name
                    && app.vm_id == listed.vm_id
                    && app.owner_public_hex == listed.owner_public_hex
                    && app.compose_sha256 == listed.compose_sha256
                    && compose == expected
                    && confirms_region(
                        planned_region,
                        app.placed_region.as_deref(),
                        app.region.as_deref(),
                    )?
            }
            Self::AppGet {
                vm_id,
                name,
                placed_region,
                region,
                compose_sha256,
                compose,
                ..
            } => {
                confirms_region(planned_region, placed_region.as_deref(), region.as_deref())?;
                vm_id == &listed.vm_id
                    && name == &listed.name
                    && compose_sha256 == &listed.compose_sha256
                    && compose == expected
            }
        })
    }
}

impl Rehearsal {
    fn checkpoint(intent: Intent, state: Phase) -> Result<Self> {
        let mut bytes = [0; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| anyhow!("Cannot create a rehearsal challenge"))?;
        Ok(Self {
            intent,
            state,
            challenge: hex::encode(bytes),
            issued_at: Utc::now().timestamp(),
        })
    }

    fn check_scope(&self, snapshot: &Snapshot, now: i64) -> Result<()> {
        let intent = &self.intent;
        ensure!(
            snapshot.challenge == self.challenge
                && snapshot.observed_at >= self.issued_at
                && (now - 60..=now).contains(&snapshot.observed_at),
            "Stale, future or unrelated rehearsal snapshot. Collect a fresh observation"
        );
        ensure!(
            snapshot.complete
                && snapshot.account == intent.account
                && snapshot.project == intent.project
                && snapshot
                    .apps
                    .iter()
                    .all(|a| a.account == intent.account && a.project == intent.project),
            "Incomplete listing or wrong account or project. Do not retry creation"
        );
        Ok(())
    }

    fn candidate<'a>(intent: &Intent, snapshot: &'a Snapshot, compose: &str) -> Result<&'a str> {
        let detail = snapshot
            .detail
            .as_ref()
            .context("No detailed VM observation. Outcome uncertain. Do not retry creation")?;
        let mut matches = snapshot.apps.iter().filter(|a| {
            a.name == intent.name
                || a.vm_id == detail.vm_id()
                || a.owner_public_hex == intent.owner_public_hex
                || a.compose_sha256 == intent.compose_sha256
        });
        let app = matches
            .next()
            .context("No matching VM in the listing. Outcome uncertain. Do not retry creation")?;
        ensure!(
            matches.next().is_none(),
            "Ambiguous VM listing. Do not retry creation"
        );
        ensure!(
            detail.matches(app, compose, &intent.region)?
                && app.name == intent.name
                && confirms_region(
                    &intent.region,
                    app.placed_region.as_deref(),
                    app.region.as_deref()
                )?
                && app.owner_public_hex == intent.owner_public_hex
                && app.compose_sha256 == intent.compose_sha256,
            "VM detail, owner, region or Compose mismatch. Keep the checkpoint"
        );
        if let Some(allocation) = &snapshot.allocation {
            allocation.check_region(&intent.region)?;
        }
        Ok(&app.vm_id)
    }

    fn save(&self, path: &Path) -> Result<()> {
        let dir = path.parent().context("Missing journal directory")?;
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        temp.write_all(&serde_json::to_vec_pretty(self)?)?;
        temp.as_file().sync_all()?;
        match self.state {
            Phase::CreateUncertain => temp.persist_noclobber(path)?,
            Phase::Recovered { .. } => temp.persist(path)?,
        };
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    const LIMIT: u64 = 8 * 1024 * 1024;
    ensure!(
        path.symlink_metadata()?.is_file(),
        "Expected a regular rehearsal file"
    );
    let mut bytes = Vec::new();
    let size = File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(size as u64 <= LIMIT, "Rehearsal file too large");
    serde_json::from_slice(&bytes).map_err(|_| anyhow!("Invalid rehearsal file"))
}

fn intent(worker: &HippiusWorker, network: Network, account: &str, project: &str) -> Intent {
    Intent {
        account: account.into(),
        project: project.into(),
        network: network.to_string(),
        name: worker.app_name.clone(),
        region: worker.region.clone(),
        owner_public_hex: worker.owner_public_hex.clone(),
        compose_sha256: worker.compose_sha256.clone(),
    }
}

pub(crate) fn rehearse(
    cfg: &Config,
    name: &str,
    account: &str,
    project: &str,
    snapshot: Option<&Path>,
    cleanup: Option<&str>,
) -> Result<()> {
    let network = selected_network(cfg)?;
    check_name(name)?;
    for value in [account, project] {
        check_name(value).context("Use lowercase synthetic account and project IDs")?;
    }
    let path = config::config_path().with_file_name(format!("rehearsal-{network}-{name}.json"));
    let observation = snapshot.map(read_json::<Snapshot>).transpose()?;
    println!("Offline Hippius rehearsal only. No cloud requests, worker links or deletions.");
    config::with_config_lock(|| {
        // Only this disposable copy sees simulated bindings. Never save it as config.
        let mut entry = config::load()?
            .networks
            .remove(network.as_str())
            .context("Missing network for rehearsal")?;
        let worker = entry
            .hippius_worker(name)
            .filter(|w| w.app_name == name && w.pending == Pending::Prepared && w.canary.is_none())
            .context("Rehearsal needs an unlinked, prepared Hippius plan on this network")?;
        let compose = worker.compose(network)?;
        let secret_names = worker.secret_names.clone();
        ensure!(
            worker.region.len() == 2 && worker.region.bytes().all(|c| c.is_ascii_uppercase()),
            "Invalid stored region"
        );
        let expected = intent(worker, network, account, project);
        let journal = if path.try_exists()? {
            let existing = read_json::<Rehearsal>(&path)?;
            ensure!(
                existing.intent == expected,
                "Rehearsal scope or plan changed. Keep the original checkpoint"
            );
            existing
        } else {
            ensure!(
                observation.is_none(),
                "Start a rehearsal without --snapshot first"
            );
            let initial = Rehearsal::checkpoint(expected, Phase::CreateUncertain)?;
            initial.save(&path)?;
            println!("Saved intent before simulating create. Response lost.");
            initial
        };
        let Some(snapshot) = observation.as_ref() else {
            match journal.state {
                Phase::CreateUncertain => println!(
                    "Create outcome unknown. Do not retry creation. Resume with --snapshot."
                ),
                Phase::Recovered { stage, .. } => println!("{}", stage.status()),
            }
            return Ok(());
        };
        reconcile(
            &mut entry,
            &path,
            journal,
            snapshot,
            &compose,
            &secret_names,
            cleanup,
        )
    })
}

fn reconcile(
    entry: &mut NetworkEntry,
    path: &Path,
    journal: Rehearsal,
    snapshot: &Snapshot,
    compose: &str,
    secret_names: &[String],
    cleanup: Option<&str>,
) -> Result<()> {
    journal.check_scope(snapshot, Utc::now().timestamp())?;
    let name = &journal.intent.name;
    let digest = &journal.intent.compose_sha256;
    let (id, stage, address) = match journal.state {
        Phase::CreateUncertain => {
            ensure!(
                cleanup.is_none() && snapshot.event.is_none(),
                "Recover a unique VM before checking guest or cleanup"
            );
            let id = Rehearsal::candidate(&journal.intent, snapshot, compose)?;
            entry.bind_hippius(name, digest, id)?;
            (id.to_owned(), Stage::Linked, None)
        }
        Phase::Recovered {
            vm_id,
            stage,
            mut address,
        } => {
            entry.bind_hippius(name, digest, &vm_id)?;
            if stage.after_delete() {
                ensure!(
                    cleanup.is_none()
                        && snapshot.event.is_some()
                        && snapshot.apps.is_empty()
                        && snapshot.detail.is_none()
                        && snapshot.allocation.is_none(),
                    "Delete already simulated. Only VM and IPv4 checks are allowed"
                );
            } else {
                let id = Rehearsal::candidate(&journal.intent, snapshot, compose)?;
                entry.bind_hippius(name, digest, id)?;
            }
            let next = if let Some(target) = cleanup {
                ensure!(
                    target == vm_id && snapshot.event.is_none(),
                    "Cleanup requires only the recovered VM ID and fresh identity"
                );
                Stage::DeleteUncertain
            } else if let Some(event) = &snapshot.event {
                if matches!(
                    event,
                    Event::Runtime(_) | Event::Provision { .. } | Event::Stream { .. }
                ) {
                    let allocation = snapshot
                        .allocation
                        .as_ref()
                        .context("Need current VM and IPv4 records")?;
                    // Snapshots record the whole second, while Compute includes fractions.
                    let observed_at = DateTime::from_timestamp(snapshot.observed_at, 999_999_999)
                        .context("Invalid snapshot time")?;
                    let observed = allocation.applied(&vm_id, observed_at)?.context(
                        "IPv4 pending. Keep the checkpoint and check again without retrying create or reboot",
                    )?;
                    ensure!(
                        address.is_none_or(|ip| ip == observed),
                        "Dedicated IPv4 changed. Keep the checkpoint"
                    );
                    if let Some(Detail::AppGet {
                        public_ip: Some(ip),
                        ..
                    }) = &snapshot.detail
                    {
                        ensure!(*ip == observed, "App and Compute IPv4 records disagree");
                    }
                    address = Some(observed);
                }
                stage.advance(
                    event,
                    &journal.intent,
                    &vm_id,
                    &journal.challenge,
                    secret_names,
                )?
            } else {
                stage
            };
            (vm_id, next, address)
        }
    };
    let message = stage.status();
    let state = Phase::Recovered {
        vm_id: id,
        stage,
        address,
    };
    Rehearsal::checkpoint(journal.intent, state)?.save(path)?;
    if cleanup.is_some() {
        println!("Simulated cleanup identity checks passed. No deletion authorized or performed.");
    } else if snapshot.event.is_none() {
        println!("Recovered simulated VM. No guest verification or provisioning performed.");
    }
    println!("{message}");
    Ok(())
}
