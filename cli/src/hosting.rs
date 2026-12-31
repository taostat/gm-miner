//! Hosting is independent of the inference provider and the miner's offers.

use std::fmt;

use anyhow::{ensure, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{config::NetworkEntry, hippius_package, network::Network};

pub const WORKER_LIMIT: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum Cloud {
    #[default]
    Phala,
    Hippius,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Registration {
    First,
    Add,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Pending {
    Prepared,
    VerifyGuest {
        vm_id: String,
    },
    ProvisionUncertain {
        vm_id: String,
        pushed_spki: Option<String>,
    },
    DeleteUncertain {
        vm_id: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedGuest {
    pub manifest_sha256: String,
    pub spki_sha256: String,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HippiusWorker {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary: Option<CanaryScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_guest: Option<VerifiedGuest>,
    pub app_name: String,
    pub region: String,
    pub registration: Registration,
    pub image: String,
    pub secret_names: Vec<String>,
    pub compose_sha256: String,
    pub owner_public_hex: String,
    pub pending: Pending,
    owner_pem: String,
    node_secret: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryScope {
    pub account: String,
    pub project: String,
}

impl fmt::Debug for HippiusWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HippiusWorker")
            .field("app_name", &self.app_name)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

/// # Errors
/// Rejects empty names, option-like strings and path components.
pub fn check_name(name: &str) -> Result<()> {
    ensure!(
        (1..=63).contains(&name.len())
            && !name.starts_with('-')
            && !name.ends_with('-')
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
        "Use 1–63 lowercase letters, digits or internal hyphens for the Hippius app name"
    );
    Ok(())
}

pub(crate) fn canary_compose(base: &str) -> Result<String> {
    let marker = "      - \"hippius-start\"\n";
    ensure!(
        base.matches(marker).count() == 1,
        "Unknown Hippius entrypoint"
    );
    Ok(base.replace(marker, &format!("{marker}      - \"--testnet-canary\"\n")))
}

impl HippiusWorker {
    /// # Errors
    /// Invalid candidate inputs or an unavailable OS random source.
    pub fn prepare(
        network: Network,
        app_name: String,
        region: String,
        registration: Registration,
        image: String,
        mut secret_names: Vec<String>,
    ) -> Result<Self> {
        check_name(&app_name)?;
        ensure!(
            region.len() == 2 && region.bytes().all(|c| c.is_ascii_uppercase()),
            "Expected a two-letter region"
        );
        secret_names.push("GM_NODE_SECRET".to_owned());
        secret_names.sort_unstable();
        let keys = hippius_package::generate_keys()?;
        let compose =
            hippius_package::render(network, &image, &keys.owner_public_hex, &secret_names)?;
        Ok(Self {
            app_name,
            region,
            registration,
            image,
            secret_names,
            compose_sha256: hex::encode(Sha256::digest(compose.as_bytes())),
            owner_public_hex: keys.owner_public_hex,
            owner_pem: keys.owner_pem,
            node_secret: keys.node_secret,
            pending: Pending::Prepared,
            canary: None,
            verified_guest: None,
        })
    }

    /// # Errors
    /// Refuses to resume with a different network, template, key or workload.
    pub fn compose(&self, network: Network) -> Result<String> {
        check_name(&self.app_name)?;
        hippius_package::validate_owner(&self.owner_pem, &self.owner_public_hex)?;
        ensure!(
            self.node_secret.len() == 64 && self.node_secret.bytes().all(|b| b.is_ascii_hexdigit()),
            "Invalid stored node secret"
        );
        let text = hippius_package::render(
            network,
            &self.image,
            &self.owner_public_hex,
            &self.secret_names,
        )?;
        let text = if self.canary.is_some() {
            ensure!(
                network == Network::Testnet
                    && self.secret_names == ["GM_NODE_SECRET", "OPENAI_API_KEY"],
                "Invalid canary plan"
            );
            canary_compose(&text)?
        } else {
            text
        };
        ensure!(
            hex::encode(Sha256::digest(text.as_bytes())) == self.compose_sha256,
            "Hippius plan has changed. Check the network, template version and Compose digest"
        );
        Ok(text)
    }

    pub(crate) fn owner_pem(&self) -> &str {
        &self.owner_pem
    }

    pub(crate) fn test_node(&self) -> String {
        format!("gm-pilot-{}", self.node_secret)
    }

    /// # Errors
    /// Seal the distinct canary entrypoint into the measured Compose before persisting.
    pub fn into_canary(mut self, scope: CanaryScope) -> Result<Self> {
        ensure!(self.pending == Pending::Prepared && self.canary.is_none());
        let compose = self.compose(Network::Testnet)?;
        self.canary = Some(scope);
        self.compose_sha256 = hex::encode(Sha256::digest(canary_compose(&compose)?));
        self.compose(Network::Testnet)?;
        Ok(self)
    }

    #[must_use]
    pub fn vm_id(&self) -> Option<&str> {
        match &self.pending {
            Pending::Prepared => None,
            Pending::VerifyGuest { vm_id }
            | Pending::ProvisionUncertain { vm_id, .. }
            | Pending::DeleteUncertain { vm_id } => Some(vm_id),
        }
    }

    /// # Errors
    /// Never change the resource associated with an existing worker.
    pub fn bind(&mut self, vm_id: &str) -> Result<()> {
        crate::hippius::check_vm_id(vm_id)?;
        ensure!(
            !vm_id.is_empty() && self.vm_id().is_none_or(|current| current == vm_id),
            "Refusing to replace a tracked Hippius VM ID"
        );
        ensure!(
            !matches!(self.pending, Pending::DeleteUncertain { .. }),
            "Canary cleanup pending"
        );
        if self.pending == Pending::Prepared {
            self.pending = Pending::VerifyGuest {
                vm_id: vm_id.to_owned(),
            };
        }
        Ok(())
    }
}

impl NetworkEntry {
    #[must_use]
    pub fn has_phala_handle(&self, id: &str) -> bool {
        self.worker_by_app_id(id).is_some()
            || self.worker_by_id(id).is_some()
            || self.worker_by_app_name(id).is_some()
    }

    #[must_use]
    pub fn hippius_worker(&self, id: &str) -> Option<&HippiusWorker> {
        self.hippius_workers
            .iter()
            .find(|w| w.app_name == id || w.vm_id() == Some(id))
    }

    /// # Errors
    /// Protect both namespaces when a worker's name is also a removal handle.
    pub fn check_phala_handle(&self, id: &str) -> Result<()> {
        ensure!(
            self.hippius_worker(id).is_none(),
            "This is a Hippius worker. Refusing Phala operations. Use gmcli worker list --local"
        );
        Ok(())
    }

    /// # Errors
    /// Enforce this again inside the config lock, after any remote checks.
    pub fn reserve_hippius(&mut self, worker: HippiusWorker) -> Result<()> {
        let name = &worker.app_name;
        ensure!(
            !self.has_phala_handle(name) && self.hippius_worker(name).is_none(),
            "Worker name or ID already in use on this network. Use gmcli worker resume for a prepared Hippius worker"
        );
        ensure!(
            worker.registration != Registration::First
                || (self.workers.is_empty()
                    && self.legacy_node_secret().is_none()
                    && self
                        .hippius_workers
                        .iter()
                        .all(|w| w.registration != Registration::First)),
            "A first worker is already tracked. Use gmcli worker add --cloud hippius or check stale Phala records with gmcli worker reconcile"
        );
        ensure!(
            self.hippius_workers.len() < WORKER_LIMIT,
            "Local Hippius plan limit of {WORKER_LIMIT} reached. Use gmcli worker list --local"
        );
        self.hippius_workers.push(worker);
        Ok(())
    }

    /// # Errors
    /// Rejects stale snapshots, cross-cloud handle collisions and ID changes.
    pub fn bind_hippius(&mut self, name: &str, digest: &str, id: &str) -> Result<()> {
        ensure!(
            !self.has_phala_handle(id)
                && self
                    .hippius_worker(id)
                    .is_none_or(|other| other.app_name == name),
            "VM ID conflicts with another worker"
        );
        let worker = self
            .hippius_workers
            .iter_mut()
            .find(|w| w.app_name == name && w.compose_sha256 == digest)
            .context("Hippius plan changed while checking the VM")?;
        worker.bind(id)
    }
}
