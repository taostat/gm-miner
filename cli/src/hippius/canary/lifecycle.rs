use anyhow::{ensure, Context as _, Result};
use serde_json::{json, value::RawValue, Value};

use super::{identity, read, scope, HippiusWorker, Pending, Session, VerifiedGuest};
use crate::hippius::{check_vm_id, digest, present, Allocation};
use crate::hosting::CanaryScope;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

#[derive(Deserialize)]
struct ReportedIdentity {
    #[serde(default, deserialize_with = "present")]
    name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    owner_public_hex: Option<String>,
    #[serde(default, deserialize_with = "present")]
    compose_sha256: Option<String>,
    #[serde(default, deserialize_with = "present")]
    compose: Option<String>,
    #[serde(default, deserialize_with = "present")]
    flavor: Option<String>,
}

impl ReportedIdentity {
    fn matches(self, expected: &super::Expected) -> bool {
        self.name.is_none_or(|v| v == expected.name)
            && self
                .owner_public_hex
                .is_none_or(|v| v == expected.owner_public_hex)
            && self
                .compose_sha256
                .is_none_or(|v| v == expected.compose_sha256)
            && self
                .compose
                .is_none_or(|v| hex::encode(Sha256::digest(v)) == expected.compose_sha256)
            && self.flavor.is_none_or(|v| v == "small")
    }
}

#[derive(Deserialize)]
struct ReportedScope {
    #[serde(default, deserialize_with = "present")]
    account: Option<String>,
    #[serde(default, deserialize_with = "present")]
    account_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    project: Option<String>,
    #[serde(default, deserialize_with = "present")]
    project_id: Option<String>,
    public_ip: Option<Box<RawValue>>,
    facts: Option<Box<RawValue>>,
}

impl ReportedScope {
    fn matches(&self, expected: &CanaryScope) -> bool {
        [&self.account, &self.account_id]
            .into_iter()
            .flatten()
            .all(|id| id == &expected.account)
            && [&self.project, &self.project_id]
                .into_iter()
                .flatten()
                .all(|id| id == &expected.project)
    }
}

// Inspect scope before projecting provider JSON into the narrower runtime and allocation types.
pub(in crate::hippius) fn check_response_scope(
    session: &super::Expected,
    args: &[&str],
    output: &[u8],
) -> Result<()> {
    if matches!(
        args,
        ["compute", "vms", "get", _] | ["compute", "app-engine", "apps", "get", _]
    ) {
        ensure!(
            serde_json::from_slice::<ReportedIdentity>(output).is_ok_and(|r| r.matches(session)),
            "VM identity, owner or Small flavor does not match the canary plan"
        );
    }
    let expected = &session.scope;
    let invalid = "Hippius response has an invalid or conflicting account or project";
    let matches = match args {
        ["api", "GET", "/compute/app-engine/apps/", "--all"] => {
            serde_json::from_slice::<Vec<ReportedScope>>(output)
                .is_ok_and(|apps| apps.iter().all(|app| app.matches(expected)))
        }
        ["account", "get"]
        | ["compute", "app-engine", "apps", ..]
        | ["compute", "vms" | "public-ip", ..] => {
            let record = serde_json::from_slice::<ReportedScope>(output)
                .ok()
                .context(invalid)?;
            let nested = match args {
                ["compute", "public-ip", ..] => record.public_ip.as_deref(),
                ["compute", "app-engine", "apps", "verify", ..] => record.facts.as_deref(),
                _ => None,
            };
            record.matches(expected)
                && nested.is_none_or(|value| {
                    serde_json::from_str::<ReportedScope>(value.get())
                        .is_ok_and(|scope| scope.matches(expected))
                })
        }
        _ => true,
    };
    ensure!(matches, invalid);
    Ok(())
}

fn hash(field: &Value) -> Result<&str> {
    field
        .as_str()
        .filter(|v| digest(v) && v.bytes().any(|b| b != b'0'))
        .context("Invalid guest evidence digest")
}

pub(super) fn verify(
    verdict: &Value,
    w: &HippiusWorker,
    vm: &str,
    pushed: Option<&str>,
) -> Result<VerifiedGuest> {
    let facts = &verdict["facts"];
    ensure!(
        verdict["format"] == "hippius.app-verdict.v1"
            && verdict["level"] == "running"
            && verdict.get("failed_step").is_none()
            && facts["vm_id"] == vm
            && facts["compose_sha256"] == w.compose_sha256
            && matches!(facts["manifest_trust"].as_str(), Some("pinned" | "index"))
            && facts["nonce_source"] == "fresh"
            && facts["spki_source"] == "handshake"
            && facts["channel_bound"] == true
            && facts["spki_bound"] == true
            && facts["observation"]["state"] == "running"
            && facts["observation"]["foreign"] == 0,
        "Expected fresh, channel-bound running evidence for this VM and Compose"
    );
    hash(&facts["nonce_hex"])?;
    let guest = VerifiedGuest {
        manifest_sha256: hash(&facts["manifest_sha256"])?.to_owned(),
        spki_sha256: hash(&facts["spki_sha256"])?.to_owned(),
    };
    ensure!(
        pushed.is_none_or(|key| key == guest.spki_sha256),
        "Guest key changed after owner delivery"
    );
    if let Some(previous) = &w.verified_guest {
        let recovery = pushed.is_some() || matches!(w.pending, Pending::ProvisionUncertain { .. });
        ensure!(
            guest.manifest_sha256 == previous.manifest_sha256
                && (guest.spki_sha256 != previous.spki_sha256) == recovery,
            "Expected the original manifest and a new guest key only after recovery"
        );
    }
    Ok(guest)
}

impl Session {
    /// # Errors
    /// A runtime hint never authorizes delivery.
    pub async fn report(&self, w: &HippiusWorker, vm: &str, wait_ip: bool) -> Result<String> {
        let app = self.app(w, vm).await?;
        if wait_ip {
            app.wait_for_ipv4().await?;
        }
        let state = app.runtime_state().await?;
        let mut report = format!("{state} (unverified runtime report)");
        if matches!(w.pending, Pending::ProvisionUncertain { .. }) {
            report += " · delivery uncertain. Do not repeat push-secrets";
        } else if state == "awaiting-secrets" {
            report += " · action required. Memory-only secrets are lost on reboot";
        }
        if state == "awaiting-secrets" && !matches!(w.pending, Pending::ProvisionUncertain { .. })
            || state == "running" && matches!(w.pending, Pending::ProvisionUncertain { .. })
        {
            use std::fmt::Write as _;
            write!(
                report,
                ". Verify with gmcli --network testnet worker resume {} --provision-canary",
                w.app_name
            )?;
        }
        Ok(report)
    }

    /// # Errors
    /// The caller checkpoints intent durably before the single destructive invocation.
    pub async fn delete(
        &self,
        w: &HippiusWorker,
        checkpoint: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let vm = w.vm_id().context("Missing canary VM")?;
        check_vm_id(vm)?;
        let expected = scope(&w.image)?;
        ensure!(
            w.canary.as_ref() == Some(&expected)
                && !matches!(w.pending, Pending::DeleteUncertain { .. }),
            "Wrong canary scope or cleanup already pending"
        );
        let args = ["compute", "vms", "delete", vm, "--yes"];
        let mut dry = vec!["--dry-run"];
        dry.extend(args);
        let plan: Value = read(&self.cli, &dry).await?;
        let request = |method| {
            json!({
                "method":method, "url":format!("https://api.hippius.com/api/compute/vms/{vm}/"),
                "account_header":expected.account,"project_header":expected.project,
                "billing_header":null, "body":null
            })
        };
        ensure!(
            plan["dry_run"] == true
                && plan["confirmation"] == true
                && plan["requests"] == json!([request("GET"), request("DELETE")]),
            "Unexpected VM deletion plan or scope"
        );
        self.checked_app(w, vm, super::Check::Delete).await?;
        crate::hippius::compute::Lease::read(&self.cli, vm).await?;
        identity(&self.cli, w).await?;
        checkpoint()?;
        let reply: Value = read(&self.cli, &args).await?;
        ensure!(
            reply["vm_id"] == vm
                && matches!(
                    reply["status"].as_str(),
                    Some("decommissioning" | "decommissioned")
                ),
            "Unexpected VM deletion acknowledgement"
        );
        Ok(())
    }

    /// # Errors
    /// Only independent Compute observations can confirm that the VM and lease are gone.
    pub async fn confirm_release(&self, w: &HippiusWorker) -> Result<()> {
        let Pending::DeleteUncertain { vm_id } = &w.pending else {
            anyhow::bail!("No pending cleanup")
        };
        check_vm_id(vm_id)?;
        identity(&self.cli, w).await?;
        let allocation = Allocation::read(&self.cli, vm_id).await?;
        allocation.check_region(&w.region)?;
        ensure!(allocation.released(vm_id)?, "IPv4 release unconfirmed");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_running_requires_a_fresh_bound_guest_and_rotated_key_only_after_delivery(
    ) -> Result<()> {
        let mut worker = super::super::tests::worker()?;
        worker.bind("vm-1")?;
        let key = "a".repeat(64);
        let mut verdict = json!({
            "format":"hippius.app-verdict.v1","level":"running",
            "facts":{
                "vm_id":"vm-1","compose_sha256":worker.compose_sha256,
                "manifest_trust":"index","manifest_sha256":"b".repeat(64),
                "nonce_source":"fresh","nonce_hex":"c".repeat(64),
                "spki_source":"handshake","spki_sha256":key,
                "channel_bound":true,"spki_bound":true,
                "observation":{"state":"running","foreign":0}
            }
        });
        let check =
            |v: &Value, w: &HippiusWorker, pushed: Option<&str>| verify(v, w, "vm-1", pushed);
        for field in [
            "/level",
            "/format",
            "/facts/vm_id",
            "/facts/compose_sha256",
            "/facts/manifest_trust",
            "/facts/manifest_sha256",
            "/facts/nonce_source",
            "/facts/nonce_hex",
            "/facts/spki_source",
            "/facts/spki_sha256",
            "/facts/channel_bound",
            "/facts/spki_bound",
            "/facts/observation/state",
            "/facts/observation/foreign",
        ] {
            let mut bad = verdict.clone();
            *bad.pointer_mut(field).context("fixture")? = json!(null);
            ensure!(
                check(&bad, &worker, Some(&key)).is_err(),
                "accepted {field}"
            );
        }
        let first = check(&verdict, &worker, Some(&key))?;
        worker.verified_guest = Some(first);
        check(&verdict, &worker, None)?;
        ensure!(check(&verdict, &worker, Some(&key)).is_err());
        let next = "d".repeat(64);
        verdict["facts"]["spki_sha256"] = json!(next);
        ensure!(check(&verdict, &worker, None).is_err());
        ensure!(check(&verdict, &worker, Some(&key)).is_err());
        check(&verdict, &worker, Some(&next))?;
        worker.pending = Pending::ProvisionUncertain {
            vm_id: "vm-1".into(),
            pushed_spki: None,
        };
        worker.bind("vm-1")?;
        check(&verdict, &worker, None)?;
        verdict["facts"]["manifest_sha256"] = json!("f".repeat(64));
        ensure!(check(&verdict, &worker, Some(&next)).is_err());
        Ok(())
    }
}
