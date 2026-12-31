//! Explicit testnet-only operations. A lost create reply is reconciled by reads only.
use std::{
    env,
    io::Write as _,
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context as _, Result};
use serde_json::{json, Value};
use tempfile::{NamedTempFile, TempDir};

use super::{
    capabilities, capacity, check_funding, compute::AppliedLease, index, match_app_with, rate,
    read, Allocation, Cli, MatchedApp, Runway,
};
use crate::{
    hosting::{CanaryScope, HippiusWorker, Pending, VerifiedGuest},
    network::Network,
};

mod lifecycle;
pub(super) use lifecycle::check_response_scope;

pub(super) struct Expected {
    scope: CanaryScope,
    name: String,
    owner_public_hex: String,
    compose_sha256: String,
}

pub(super) fn budget(runway: &Runway, prices: &Value) -> Result<()> {
    let hourly = rate(&prices["vm"]["small"])?
        .checked_add(rate(&prices["public_ip"])?)
        .context("Invalid combined price")?;
    ensure!(
        (1..=49_000_000_000_000_000).contains(&hourly)
            && prices.get("decimals").is_none_or(|v| v == 18),
        "Small plus public IPv4 exceeds 0.049 credits/hour or pricing is unavailable"
    );
    check_funding(
        runway,
        prices,
        env::var("GM_HIPPIUS_ALLOW_HIDDEN_BALANCE").as_deref() == Ok("1"),
    )
}

/// # Errors
/// A scoped profile and a separate approved image are mandatory for every write.
pub fn scope(image: &str) -> Result<CanaryScope> {
    ensure!(
        env::var("GM_HIPPIUS_TESTNET_IMAGE").as_deref() == Ok(image)
            && !image.ends_with(&"0".repeat(64)),
        "Testnet image not approved"
    );
    profile()
}

fn profile() -> Result<CanaryScope> {
    ensure!(
        env::var_os("HIPPIUS_BILLING").is_none()
            && env::var_os("HIPPIUS_API_URL").is_none()
            && env::var_os("HIPPIUS_TOKEN").is_none()
            && env::var_os("HIPPIUS_TOKEN_ORIGIN").is_none(),
        "Use a named Hippius profile and the official API"
    );
    let value = |name| -> Result<String> {
        let v = env::var(name)
            .context("Set HIPPIUS_PROFILE, HIPPIUS_ACCOUNT and HIPPIUS_PROJECT explicitly")?;
        ensure!(!v.trim().is_empty() && v.trim() == v, "Empty Hippius scope");
        Ok(v)
    };
    value("HIPPIUS_PROFILE")?;
    Ok(CanaryScope {
        account: value("HIPPIUS_ACCOUNT")?,
        project: value("HIPPIUS_PROJECT")?,
    })
}

fn enabled(worker: &HippiusWorker) -> Result<()> {
    let home = PathBuf::from(env::var_os("HOME").context("Missing home directory")?);
    let pause = home.join(".config/saygm/hippius-provisioning.paused");
    ensure!(
        home.is_absolute()
            && matches!(pause.symlink_metadata(),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
            && worker.canary.as_ref() == Some(&scope(&worker.image)?),
        "Provisioning paused or account/project changed"
    );
    Ok(())
}

async fn identity(cli: &Cli, worker: &HippiusWorker) -> Result<()> {
    let expected = worker.canary.as_ref().context("Not a canary")?;
    ensure!(
        matches!(cli, Cli::Canary(_, session) if &session.scope == expected)
            && &profile()? == expected,
        "Wrong Hippius profile scope"
    );
    let a: Value = read(cli, &["account", "get"]).await?;
    ensure!(
        a["id"] == expected.account && a["selected_project"] == expected.project,
        "Wrong Hippius account or project"
    );
    Ok(())
}

// Hippius refuses owner keys under a shared writable parent (including /tmp).
fn staging() -> Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    Ok(builder.tempdir()?)
}

fn file(dir: &TempDir, data: &[u8]) -> Result<NamedTempFile> {
    let mut f = NamedTempFile::new_in(dir.path())?;
    f.write_all(data)?;
    f.flush()?;
    Ok(f)
}

fn path(f: &NamedTempFile) -> Result<&str> {
    f.path()
        .to_str()
        .context("Expected UTF-8 staging directory")
}

fn validate(v: &Value, w: &HippiusWorker) -> Result<()> {
    ensure!(
        v["compose_sha256"] == w.compose_sha256
            && v["issues"] == json!([])
            && v["tls"] == json!({"port":443,"upstream":"gm-miner:8080","alpn":["h2"]})
            && v["secrets_source"] == "owner"
            && v["secrets_persistence"] == "memory"
            && v["logs"] == "none"
            && v["publish_compose"] == false
            && v["published_ports"] == json!([])
            && v["services"] == json!([{"name":"gm-miner","image":w.image}])
            && v["secret_names"] == json!(w.secret_names),
        "Server changed canary Compose policy"
    );
    Ok(())
}

fn write_export(w: &HippiusWorker, output: &Path, data: &Value) -> Result<()> {
    ensure!(
        w.canary.is_some()
            && matches!(w.pending, crate::hosting::Pending::VerifyGuest { .. })
            && output.is_absolute(),
        "Expected a linked testnet canary and an absolute output path"
    );
    w.compose(Network::Testnet)?;
    let mut tmp = NamedTempFile::new_in(output.parent().context("Missing export directory")?)?;
    serde_json::to_writer(&mut tmp, data)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(output)
        .context("Cannot create new canary export")?;
    Ok(())
}

/// Export only the fields needed for independent approval. Never serialize the worker.
///
/// # Errors
/// Refuses unlinked or stale plans, non-absolute paths and existing destinations.
pub fn export_candidate(w: &HippiusWorker, output: &Path) -> Result<()> {
    write_export(
        w,
        output,
        &json!({
            "version": "hippius-canary-input-v1",
            "app_name": w.app_name,
            "vm_id": w.vm_id(),
            "region": w.region,
            "image": w.image,
            "owner_public_hex": w.owner_public_hex,
            "compose_sha256": w.compose_sha256,
        }),
    )
}

/// Write only the synthetic gateway fixture. Never include the owner or provider keys.
///
/// # Errors
/// Refuses real workers, stale plans, non-absolute paths and existing destinations.
pub fn export_fixture(w: &HippiusWorker, output: &Path) -> Result<()> {
    let node = w.test_node();
    let slot = crate::slots::derive_slot_id("openai", "synthetic-hippius-openai", &node)?;
    write_export(
        w,
        output,
        &json!({"compose_sha256":w.compose_sha256,"node":node,"slot":slot}),
    )
}

// An IP edge can serve several countries. Only top-level placement fields count.
fn confirms_placement(record: &Value, expected: &str) -> Result<bool> {
    let field = |key: &str| match &record[key] {
        Value::Null => Ok(None),
        value => value
            .as_str()
            .map(Some)
            .context("Invalid Hippius region field"),
    };
    super::confirms_region(expected, field("placed_region")?, field("region")?)
}

pub struct Session {
    cli: Cli,
    compose: NamedTempFile,
    scratch: TempDir,
    digest: String,
}

enum Check {
    Inspect,
    Running(std::net::Ipv4Addr),
    Delete,
}

impl Session {
    /// # Errors
    /// Verify the selected account and immutable workload before any cloud action.
    pub async fn open(worker: &HippiusWorker) -> Result<Self> {
        let scratch = staging()?;
        let compose = file(&scratch, worker.compose(Network::Testnet)?.as_bytes())?;
        let cli = super::executable().await?;
        let mut probe = tokio::process::Command::new(&cli);
        probe.env_clear().arg("--version");
        let v = super::invoke(probe, "version").await?;
        ensure!(
            std::str::from_utf8(&v)?.trim() == "hippius 0.33.0",
            "Canary requires hippius 0.33.0"
        );
        let cli = Cli::Canary(
            cli,
            std::sync::Arc::new(Expected {
                scope: worker.canary.clone().context("Expected canary scope")?,
                name: worker.app_name.clone(),
                owner_public_hex: worker.owner_public_hex.clone(),
                compose_sha256: worker.compose_sha256.clone(),
            }),
        );
        identity(&cli, worker).await?;
        Ok(Self {
            cli,
            compose,
            scratch,
            digest: worker.compose_sha256.clone(),
        })
    }

    async fn authorize(&self, worker: &HippiusWorker) -> Result<()> {
        enabled(worker)?;
        identity(&self.cli, worker).await?;
        let info: Value = read(&self.cli, &["compute", "app-engine", "get"]).await?;
        capabilities(&info)?;
        ensure!(
            info.get("capabilities").unwrap_or(&info)["tls_alpn"] == true,
            "No HTTP/2 support"
        );
        index::check(&self.cli).await?;
        let v = read(
            &self.cli,
            &[
                "compute",
                "app-engine",
                "validate",
                "--compose-file",
                path(&self.compose)?,
            ],
        )
        .await?;
        validate(&v, worker)
    }

    fn check_plan(plan: &Value, w: &HippiusWorker) -> Result<()> {
        let scope = w.canary.as_ref().context("Missing scope")?;
        let requests = plan["requests"]
            .as_array()
            .context("Missing deployment plan")?;
        ensure!(
            plan["dry_run"] == true && requests.len() == 2,
            "Unexpected deployment plan"
        );
        let compose = w.compose(Network::Testnet)?;
        for (request, endpoint) in requests.iter().zip(["validate", "apps"]) {
            ensure!(
                request["method"] == "POST"
                    && request["url"]
                        == format!("https://api.hippius.com/api/compute/app-engine/{endpoint}/")
                    && request["account_header"] == scope.account
                    && request["project_header"] == scope.project
                    && request["billing_header"].is_null()
                    && request["body"]["compose"] == compose,
                "Hippius plan scope or Compose changed"
            );
        }
        ensure!(
            requests[1]["body"]
                == json!({"flavor":"small","region":w.region,"name":w.app_name,"compose":compose,"secrets":{}}),
            "Unexpected deployment parameters"
        );
        Ok(())
    }

    /// # Errors
    /// Atomically persist intent via the caller before issuing the only create.
    pub async fn create(
        &self,
        w: &HippiusWorker,
        reserve: impl FnOnce() -> Result<()>,
        unreserve: impl FnOnce() -> Result<()>,
    ) -> Result<String> {
        ensure!(self.digest == w.compose_sha256 && w.vm_id().is_none());
        crate::hosting::check_name(&w.app_name)?;
        self.authorize(w).await?;
        capacity(&self.cli, &w.region, Some(&w.app_name)).await?;
        let args = [
            "compute",
            "app-engine",
            "apps",
            "create",
            "--flavor",
            "small",
            "--region",
            &w.region,
            "--name",
            &w.app_name,
            "--compose-file",
            path(&self.compose)?,
            "--no-wait",
            "--yes",
        ];
        let mut dry = vec!["--dry-run"];
        dry.extend(args);
        let plan: Value = read(&self.cli, &dry).await?;
        Self::check_plan(&plan, w)?;
        identity(&self.cli, w).await?;
        reserve()?;
        // Only this check is known to precede the create invocation. Once
        // started, even an unsuccessful CLI exit can mean a billable VM.
        if let Err(error) = enabled(w) {
            unreserve().context("No launch attempted. Could not clear the local reservation")?;
            return Err(error);
        }
        let result: Value = read(&self.cli, &args)
            .await
            .context("Launch uncertain. Use worker resume. Never repeat create")?;
        let vm = result["vm_id"]
            .as_str()
            .context("Launch uncertain. Check Apps and use worker resume")?;
        super::check_vm_id(vm)?;
        Ok(vm.to_owned())
    }

    /// # Errors
    /// Recover only one app with our exact owner-bound Compose, never by name alone.
    pub async fn resolve(&self, w: &HippiusWorker, requested: Option<&str>) -> Result<String> {
        ensure!(self.digest == w.compose_sha256);
        identity(&self.cli, w).await?;
        let vm = if let Some(id) = requested.or(w.vm_id()) {
            ensure!(
                w.vm_id().is_none_or(|known| known == id),
                "Tracked VM cannot change"
            );
            id.to_owned()
        } else {
            let apps: Vec<Value> = read(
                &self.cli,
                &["api", "GET", "/compute/app-engine/apps/", "--all"],
            )
            .await?;
            let candidates: Vec<_> = apps.iter().filter(|a| a["name"] == w.app_name).collect();
            ensure!(
                candidates.len() == 1,
                "Launch uncertain. Need exactly one matching app. No create attempted"
            );
            confirms_placement(candidates[0], &w.region)?;
            candidates[0]["vm_id"]
                .as_str()
                .context("Missing app VM ID")?
                .to_owned()
        };
        self.app(w, &vm).await?;
        Ok(vm)
    }

    /// # Errors
    /// Require the original scoped plan, including placement outside the Compose digest.
    pub async fn app<'a>(&self, w: &HippiusWorker, vm: &'a str) -> Result<MatchedApp<'a>> {
        self.checked_app(w, vm, Check::Inspect).await
    }

    async fn checked_app<'a>(
        &self,
        w: &HippiusWorker,
        vm: &'a str,
        check: Check,
    ) -> Result<MatchedApp<'a>> {
        ensure!(self.digest == w.compose_sha256 && w.vm_id().is_none_or(|id| id == vm));
        let app = match_app_with(&self.cli, vm, &w.app_name, &self.digest, &w.region).await?;
        let record: Value = read(&self.cli, &["compute", "vms", "get", vm]).await?;
        ensure!(
            record["vm_id"] == vm && record["flavor"] == "small",
            "VM identity, owner or Small flavor does not match the canary plan"
        );
        match check {
            Check::Inspect => (),
            Check::Running(ip) => ensure!(
                app.public_ip == Some(ip)
                    && record["public_ip"] == ip.to_string()
                    && record["status"] == "running",
                "Canary VM or app changed address or stopped running"
            ),
            Check::Delete => ensure!(
                matches!(
                    record["status"].as_str(),
                    Some("provisioning" | "running" | "stopped" | "failed")
                ),
                "Cannot confirm a live canary VM. Check Apps before cleanup"
            ),
        }
        let vm_confirmed = confirms_placement(&record, &w.region)?;
        if !vm_confirmed && !app.region_confirmed {
            let apps: Vec<Value> = read(
                &self.cli,
                &["api", "GET", "/compute/app-engine/apps/", "--all"],
            )
            .await?;
            let mut matching = apps.iter().filter(|a| a["vm_id"] == vm);
            let listed = matching.next().context("Missing canary app in listing")?;
            ensure!(
                listed["name"] == w.app_name
                    && (listed["compose_sha256"].is_null()
                        || listed["compose_sha256"] == self.digest)
                    && confirms_placement(listed, &w.region)?
                    && matching.next().is_none(),
                "Cannot confirm canary placement. Check the VM region in Apps"
            );
        }
        Ok(app)
    }

    async fn ready(&self, w: &HippiusWorker, vm: &str, ip: std::net::Ipv4Addr) -> Result<bool> {
        loop {
            enabled(w)?;
            identity(&self.cli, w).await?;
            let app = self.checked_app(w, vm, Check::Running(ip)).await?;
            match app.runtime_state().await?.as_str() {
                "running" => return Ok(false),
                "awaiting-secrets" => return Ok(true),
                "starting" => tokio::time::sleep(std::time::Duration::from_secs(5)).await,
                _ => anyhow::bail!("Not awaiting secrets. Check Apps and use worker resume"),
            }
        }
    }

    async fn confirm_lease(
        &self,
        w: &HippiusWorker,
        vm: &str,
        expected: AppliedLease,
    ) -> Result<()> {
        Allocation::read(&self.cli, vm)
            .await?
            .confirm_lease(vm, &w.region, expected)
    }

    /// # Errors
    /// Push only synthetic data. The Hippius owner protocol verifies on the delivery socket.
    pub async fn provision(
        &self,
        w: &HippiusWorker,
        vm: &str,
        mut checkpoint: impl FnMut(Option<&str>) -> Result<()>,
    ) -> Result<VerifiedGuest> {
        ensure!(
            self.digest == w.compose_sha256
                && w.vm_id() == Some(vm)
                && !matches!(w.pending, Pending::DeleteUncertain { .. })
        );
        self.authorize(w).await?;
        let lease = self.app(w, vm).await?.applied_ipv4().await?;
        let needs_secrets = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            self.ready(w, vm, lease.address),
        )
        .await
        .context("Guest startup timed out. VM link retained. Check Apps and use worker resume")??;
        let pushed = if needs_secrets {
            ensure!(!matches!(w.pending, Pending::ProvisionUncertain { .. }), "Previous delivery uncertain. Refusing to repeat push-secrets. Inspect Apps and preserve the owner key");
            let key = self.push(w, vm, lease, || checkpoint(None)).await?;
            checkpoint(Some(&key))?;
            // Space evidence reads after the CLI's own post-push verification.
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            Some(key)
        } else if let Pending::ProvisionUncertain { pushed_spki, .. } = &w.pending {
            pushed_spki.clone()
        } else {
            None
        };
        identity(&self.cli, w).await?;
        self.checked_app(w, vm, Check::Running(lease.address))
            .await?;
        self.confirm_lease(w, vm, lease).await?;
        let verdict: Value = read(
            &self.cli,
            &[
                "compute",
                "app-engine",
                "apps",
                "verify",
                vm,
                "--compose-file",
                path(&self.compose)?,
            ],
        )
        .await?;
        let guest = lifecycle::verify(&verdict, w, vm, pushed.as_deref())?;
        self.confirm_lease(w, vm, lease).await?;
        Ok(guest)
    }

    async fn push(
        &self,
        w: &HippiusWorker,
        vm: &str,
        lease: AppliedLease,
        checkpoint: impl FnOnce() -> Result<()>,
    ) -> Result<String> {
        let owner = file(&self.scratch, w.owner_pem().as_bytes())?;
        let fixture =
            json!({"GM_NODE_SECRET":w.test_node(),"OPENAI_API_KEY":"synthetic-hippius-openai"});
        let secrets = file(&self.scratch, &serde_json::to_vec(&fixture)?)?;
        identity(&self.cli, w).await?;
        self.confirm_lease(w, vm, lease).await?;
        enabled(w)?;
        checkpoint()?;
        let pushed: Value = read(
            &self.cli,
            &[
                "compute",
                "app-engine",
                "apps",
                "push-secrets",
                vm,
                "--compose-file",
                path(&self.compose)?,
                "--owner-key-file",
                path(&owner)?,
                "--secrets-file",
                path(&secrets)?,
                "--yes",
            ],
        )
        .await
        .context("Delivery uncertain. Check with worker resume. Never repeat push-secrets")?;
        ensure!(
            pushed["vm_id"] == vm
                && pushed["compose_sha256"] == self.digest
                && pushed["status"] == "running"
                && pushed["secrets_pushed"] == 2
                && pushed["spki_sha256"].as_str().is_some_and(super::digest),
            "Provisioning unconfirmed. Verify state with worker resume"
        );
        Ok(pushed["spki_sha256"]
            .as_str()
            .context("Missing delivery key")?
            .to_owned())
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "test assertions check synthetic inputs"
)]
mod tests {
    use super::*;
    use crate::hosting::Registration;

    #[test]
    fn placement_uses_only_consistent_top_level_country_codes() -> Result<()> {
        for value in [
            json!({"placed_region":"NL"}),
            json!({"placed_region":"NL","region":"NL","public_ip_region":"FR"}),
            json!({"region":"NL"}),
            json!({"placed_region":null,"region":"NL"}),
            json!({"placed_region":"NL","region":null}),
        ] {
            assert!(confirms_placement(&value, "NL")?);
        }
        for value in [
            json!({"placed_region":"FR"}),
            json!({"placed_region":"FR","region":"NL"}),
            json!({"placed_region":"NL","region":"FR"}),
            json!({"placed_region":"FR","region":"FR"}),
            json!({"placed_region":false,"region":"NL"}),
            json!({"placed_region":"NL","region":[]}),
            json!({"placed_region":"","region":"NL"}),
            json!({"placed_region":"nl","region":"NL"}),
        ] {
            assert!(confirms_placement(&value, "NL").is_err());
        }
        assert!(!confirms_placement(
            &json!({"placed_region":null,"region":null,
            "public_ip_region":"NL","bandwidth":{"region":"NL"}}),
            "NL"
        )?);
        Ok(())
    }

    pub(super) fn worker() -> Result<HippiusWorker> {
        HippiusWorker::prepare(
            Network::Testnet,
            "canary".into(),
            "NL".into(),
            Registration::Add,
            format!("ghcr.io/taostat/gm-miner@sha256:{}", "a".repeat(64)),
            vec!["OPENAI_API_KEY".into()],
        )?
        .into_canary(CanaryScope {
            account: "account".into(),
            project: "project".into(),
        })
    }

    #[cfg(unix)]
    #[test]
    fn owner_staging_is_private_and_ephemeral() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let scratch = staging()?;
        let parent = scratch.path().to_owned();
        let owner = file(&scratch, worker()?.owner_pem().as_bytes())?;
        ensure!(owner.path().parent() == Some(parent.as_path()));
        ensure!(parent.metadata()?.permissions().mode() & 0o777 == 0o700);
        ensure!(owner.path().metadata()?.permissions().mode() & 0o777 == 0o600);
        drop(owner);
        drop(scratch);
        ensure!(!parent.exists());
        Ok(())
    }

    #[test]
    fn native_compose_matches_the_registry_and_gateway() -> Result<()> {
        let base = crate::hippius_package::render(
            Network::Testnet,
            &format!("ghcr.io/taostat/gm-miner@sha256:{}", "a".repeat(64)),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            &["GM_NODE_SECRET".into(), "OPENAI_API_KEY".into()],
        )?;
        let native = crate::hosting::canary_compose(&base)?;
        assert_eq!(
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(native)),
            "35624e99699bb91f6561eba6219d85d9d1f06d62c53ced3df5423f4739f15918"
        );
        assert!(crate::hosting::canary_compose("different").is_err());
        Ok(())
    }

    #[test]
    fn candidate_excludes_credentials_and_cannot_replace_the_private_fixture() -> Result<()> {
        let mut w = worker()?;
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("candidate.json");
        assert!(export_candidate(&w, &path).is_err());
        w.bind("vm-1")?;
        assert!(export_candidate(&w, Path::new("candidate.json")).is_err());
        export_candidate(&w, &path)?;
        assert!(export_fixture(&w, &path).is_err());
        assert!(export_candidate(&w, &path).is_err());
        let data: Value = serde_json::from_slice(&std::fs::read(&path)?)?;
        assert_eq!(
            data,
            json!({
                "version": "hippius-canary-input-v1", "app_name": "canary", "vm_id": "vm-1",
                "region": "NL", "image": w.image, "owner_public_hex": w.owner_public_hex,
                "compose_sha256": w.compose_sha256,
            })
        );
        w.compose_sha256.clear();
        assert!(export_candidate(&w, &tmp.path().join("other.json")).is_err());
        Ok(())
    }

    #[test]
    fn only_a_matching_testnet_plan_can_export_a_synthetic_fixture() -> Result<()> {
        let mut w = worker()?;
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("fixture.json");
        assert!(export_fixture(&w, &path).is_err());
        w.bind("vm-1")?;
        assert!(w.compose(Network::Mainnet).is_err());
        assert!(w.compose(Network::Testnet)?.contains("--testnet-canary"));
        export_fixture(&w, &path)?;
        assert!(export_fixture(&w, &path).is_err());
        let v: Value = serde_json::from_slice(&std::fs::read(&path)?)?;
        assert!(v.as_object().is_some_and(|o| o.len() == 3));
        assert!(
            v["node"] == w.test_node()
                && v["slot"]
                    == crate::slots::derive_slot_id(
                        "openai",
                        "synthetic-hippius-openai",
                        &w.test_node()
                    )?
                && v["compose_sha256"] == w.compose_sha256
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(path.metadata()?.permissions().mode() & 0o077, 0);
        }
        w.canary = None;
        assert!(w.compose(Network::Testnet).is_err());
        Ok(())
    }

    #[test]
    fn reject_changed_scope_workload_and_excess_cost_before_launch() -> Result<()> {
        let w = worker()?;
        let compose = w.compose(Network::Testnet)?;
        let mut validate_result = json!({"compose_sha256":w.compose_sha256,"issues":[],
            "tls":{"port":443,"upstream":"gm-miner:8080","alpn":["h2"]},
            "secrets_source":"owner","secrets_persistence":"memory","logs":"none",
            "publish_compose":false,"published_ports":[],"services":[{"name":"gm-miner","image":w.image}],"secret_names":w.secret_names});
        validate(&validate_result, &w)?;
        validate_result["tls"]["alpn"] = json!(["http/1.1"]);
        assert!(validate(&validate_result, &w).is_err());
        let req = |path: &str, body: Value| {
            json!({
                "method":"POST",
                "url":format!("https://api.hippius.com/api/compute/app-engine/{path}/"),
                "account_header":"account","project_header":"project","billing_header":null,
                "body":body
            })
        };
        let plan = json!({"dry_run":true,"requests":[
            req("validate",json!({"compose":compose})),
            req("apps",json!({"flavor":"small","region":"NL","name":"canary","secrets":{},"compose":compose}))
        ]});
        Session::check_plan(&plan, &w)?;
        for field in [
            "/requests/1/body/flavor",
            "/requests/0/body/compose",
            "/requests/1/project_header",
            "/requests/0/account_header",
            "/requests/1/url",
            "/requests/1/billing_header",
        ] {
            let mut changed = plan.clone();
            *changed.pointer_mut(field).context("field")? = json!("changed");
            assert!(Session::check_plan(&changed, &w).is_err());
        }
        let runway: Runway = serde_json::from_str(
            r#"{"gate":true,"hours":24,"balance":2,"required_for_current":0}"#,
        )?;
        let mut prices = json!({"vm":{"small":"44000000000000000"},"public_ip":"5000000000000000"});
        budget(&runway, &prices)?;
        prices["vm"]["small"] = json!("44000000000000001");
        assert!(budget(&runway, &prices).is_err());
        Ok(())
    }
}
