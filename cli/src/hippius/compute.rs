use std::{net::Ipv4Addr, time::Duration};

use anyhow::{bail, ensure, Context as _, Result};
use chrono::{DateTime, Utc};
use serde::Deserialize;

use super::{present, read, MatchedApp};

#[derive(Deserialize)]
pub struct Runtime {
    #[serde(default, deserialize_with = "present")]
    vm_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    compose_sha256: Option<String>,
    compose_sha256_reported: Option<String>,
    pub evidence_state: String,
}

impl Runtime {
    /// # Errors
    /// Rejects conflicting identity hints. The caller must independently match the app.
    pub fn check(&self, vm: &str, digest: &str) -> Result<()> {
        ensure!(
            self.vm_id.as_deref().is_none_or(|v| v == vm)
                && self.compose_sha256.as_deref().is_none_or(|v| v == digest)
                && self
                    .compose_sha256_reported
                    .as_deref()
                    .is_none_or(|v| v == digest),
            "Runtime reported a different Hippius VM or Compose digest"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
pub struct Allocation {
    vm: VmRecord,
    ip: Lease,
}

// Unlike Option's implicit default, this requires a field even when its value is null.
fn required<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

#[derive(Deserialize)]
struct VmRecord {
    vm_id: String,
    status: String,
    placed_region: Option<String>,
    region: Option<String>,
    #[serde(deserialize_with = "required")]
    public_ip: Option<Ipv4Addr>,
}

#[derive(Deserialize)]
pub(super) struct Lease {
    #[serde(default, deserialize_with = "present")]
    vm_id: Option<String>,
    #[serde(deserialize_with = "required")]
    public_ip: Option<Assignment>,
}

#[derive(Deserialize)]
struct Assignment {
    #[serde(default, deserialize_with = "present")]
    vm_id: Option<String>,
    address: Ipv4Addr,
    state: String,
    applied_at: Option<DateTime<Utc>>,
}

impl Lease {
    fn matches(&self, vm: &str) -> bool {
        self.vm_id.as_deref().is_none_or(|id| id == vm)
            && self
                .public_ip
                .as_ref()
                .and_then(|ip| ip.vm_id.as_deref())
                .is_none_or(|id| id == vm)
    }

    pub(super) async fn read(cli: &super::Cli, vm: &str) -> Result<Self> {
        let lease: Self = read(cli, &["compute", "public-ip", "get", vm]).await?;
        ensure!(lease.matches(vm), "Unexpected VM during IPv4 check");
        Ok(lease)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct AppliedLease {
    pub(super) address: Ipv4Addr,
    applied_at: DateTime<Utc>,
}

fn public(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_documentation()
        && !matches!(
            ip.octets(),
            [0 | 240..=255, ..]
                | [100, 64..=127, ..]
                | [192, 0, 0, _]
                | [192, 31, 196, _]
                | [192, 52, 193, _]
                | [192, 88, 99, _]
                | [192, 175, 48, _]
                | [168, 63, 129, 16]
                | [198, 18..=19, ..]
        )
}

impl Allocation {
    pub(super) async fn read(cli: &super::Cli, vm: &str) -> Result<Self> {
        Ok(Self {
            vm: read(cli, &["compute", "vms", "get", vm]).await?,
            ip: Lease::read(cli, vm).await?,
        })
    }

    /// # Errors
    /// Reject changes of placement during the wait for an address.
    pub fn check_region(&self, expected: &str) -> Result<()> {
        super::confirms_region(
            expected,
            self.vm.placed_region.as_deref(),
            self.vm.region.as_deref(),
        )?;
        Ok(())
    }

    fn check(&self, vm: &str) -> Result<()> {
        ensure!(
            self.vm.vm_id == vm && self.ip.matches(vm),
            "Unexpected VM during IPv4 check"
        );
        Ok(())
    }

    /// # Errors
    /// Refuses inconsistent records, non-public addresses and invalid application times.
    pub fn applied(&self, vm: &str, observed_at: DateTime<Utc>) -> Result<Option<Ipv4Addr>> {
        Ok(self
            .applied_lease(vm, observed_at)?
            .map(|lease| lease.address))
    }

    pub(super) fn applied_lease(
        &self,
        vm: &str,
        observed_at: DateTime<Utc>,
    ) -> Result<Option<AppliedLease>> {
        self.check(vm)?;
        ensure!(
            matches!(self.vm.status.as_str(), "provisioning" | "running"),
            "Unexpected VM lifecycle during IPv4 assignment"
        );
        let Some(ip) = &self.ip.public_ip else {
            return Ok(None);
        };
        ensure!(
            public(ip.address) && self.vm.public_ip.is_none_or(|addr| addr == ip.address),
            "Invalid or conflicting dedicated IPv4 address"
        );
        match ip.state.as_str() {
            "pending" | "applying" => return Ok(None),
            "applied" => (),
            _ => bail!("Unexpected IPv4 assignment state"),
        }
        let applied_at = ip
            .applied_at
            .filter(|t| *t <= observed_at)
            .context("Missing IPv4 application time or lease applied after observation")?;
        // network_ready tracks guest inbound readiness, which can lag the lease.
        Ok(
            (self.vm.status == "running" && self.vm.public_ip.is_some()).then_some(AppliedLease {
                address: ip.address,
                applied_at,
            }),
        )
    }

    pub(super) fn confirm_lease(
        &self,
        vm: &str,
        region: &str,
        expected: AppliedLease,
    ) -> Result<()> {
        self.check_region(region)?;
        ensure!(
            self.applied_lease(vm, Utc::now())? == Some(expected),
            "Canary IPv4 lease changed or is no longer applied"
        );
        Ok(())
    }

    /// # Errors
    /// Release requires an independent null lease and a decommissioned VM with no IP.
    pub fn released(&self, vm: &str) -> Result<bool> {
        self.check(vm)?;
        ensure!(
            self.vm.status == "decommissioned",
            "VM decommissioning unconfirmed"
        );
        Ok(self.vm.public_ip.is_none() && self.ip.public_ip.is_none())
    }
}

impl MatchedApp<'_> {
    /// # Errors
    /// Returns an error on inconsistent identity, failed read or expiration of the six-minute budget.
    pub async fn wait_for_ipv4(&self) -> Result<()> {
        self.applied_ipv4().await.map(|_| ())
    }

    pub(super) async fn applied_ipv4(&self) -> Result<AppliedLease> {
        let poll = async {
            loop {
                let allocation = Allocation::read(&self.hipc, self.vm_id).await?;
                allocation.check_region(&self.expected_region)?;
                if let Some(lease) = allocation.applied_lease(self.vm_id, Utc::now())? {
                    let app = super::match_app_with(
                        &self.hipc,
                        self.vm_id,
                        &self.name,
                        &self.compose_sha256,
                        &self.expected_region,
                    )
                    .await?;
                    ensure!(
                        app.public_ip.is_none_or(|ip| ip == lease.address),
                        "App and Compute IPv4 records disagree"
                    );
                    return Ok(lease);
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(360),poll)
            .await
            .context("Timed out waiting for an applied IPv4 assignment. VM link retained. Resume to check again")?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn late_lease_reassignment_even_to_the_same_address_blocks_delivery_and_verification(
    ) -> Result<()> {
        let initial = json!({
            "vm":{"vm_id":"vm-1","region":"NL","status":"running","public_ip":"1.1.1.1"},
            "ip":{"vm_id":"vm-1","public_ip":{"vm_id":"vm-1","address":"1.1.1.1","state":"applied","applied_at":"2026-01-01T00:00:00Z"}}
        });
        let allocation: Allocation = serde_json::from_value(initial.clone())?;
        let expected = allocation
            .applied_lease("vm-1", Utc::now())?
            .context("expected applied lease")?;
        allocation.confirm_lease("vm-1", "NL", expected)?;
        for (field, changed) in [
            ("/ip/public_ip/vm_id", "vm-2"),
            ("/ip/public_ip/applied_at", "2026-01-01T00:00:01Z"),
            ("/ip/public_ip/address", "8.8.8.8"),
            ("/ip/public_ip/state", "pending"),
            ("/vm/status", "stopped"),
            ("/vm/public_ip", "8.8.8.8"),
            ("/vm/region", "FR"),
            ("/vm/vm_id", "vm-2"),
        ] {
            let mut late = initial.clone();
            *late.pointer_mut(field).context("field")? = json!(changed);
            let observation: Allocation = serde_json::from_value(late)?;
            ensure!(
                observation.confirm_lease("vm-1", "NL", expected).is_err(),
                "accepted reassignment {field}"
            );
        }
        Ok(())
    }
}
