//! App Engine control-plane reads and explicit synthetic canary actions. Neither a readable release index nor a VM's
//! self-reported state establishes attestation.

use std::{env, path::PathBuf, process::Stdio, time::Duration};

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{value::RawValue, Value};
use sha2::{Digest, Sha256};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

use crate::hosting::check_name;

pub mod canary;
mod compute;
mod index;
pub use compute::{Allocation, Runtime};

const MAX_RESPONSE: usize = 8 * 1024 * 1024;

async fn executable() -> Result<PathBuf> {
    let path = env::var_os("PATH").context("Missing PATH for the Hippius CLI")?;
    for name in ["hippius", "hipc"] {
        let binary = format!("{name}{}", env::consts::EXE_SUFFIX);
        if let Some(found) = env::split_paths(&path)
            .map(|dir| dir.join(&binary))
            .find(|candidate| candidate.is_file())
        {
            // Older and unrelated packages shipped both names. Check before forwarding
            // the selected profile, account or token to an incompatible executable.
            let found = std::path::absolute(found).context("Resolve Hippius CLI path")?;
            let mut probe = Command::new(&found);
            probe.env_clear().arg("--version");
            let output = invoke(probe, "version probe").await?;
            let supported = std::str::from_utf8(&output)
                .ok()
                .and_then(|line| line.trim().strip_prefix(name)?.strip_prefix(' '))
                .and_then(|value| semver::Version::parse(value).ok())
                .is_some_and(|v| {
                    let release = (v.minor, v.patch);
                    v.major == 0
                        && v.pre.is_empty()
                        && v.build.is_empty()
                        && if name == "hippius" {
                            release >= (29, 0)
                        } else {
                            ((25, 1)..(29, 0)).contains(&release)
                        }
                });
            ensure!(
                supported,
                "Unsupported Hippius CLI. Use hippius 0.29+ or hipc 0.25.1 through 0.28.x"
            );
            return Ok(found);
        }
    }
    bail!("Install the Hippius CLI (hippius or legacy hipc) and sign in first")
}

#[derive(Clone)]
enum Cli {
    Configured(PathBuf),
    Canary(PathBuf, std::sync::Arc<canary::Expected>),
}

async fn read<T: DeserializeOwned>(hipc: &Cli, args: &[&str]) -> Result<T> {
    let label = args[..2].join(" ");
    let (Cli::Configured(binary) | Cli::Canary(binary, _)) = hipc;
    let mut command = Command::new(binary);
    command.env_clear();
    for key in [
        "PATH",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "SYSTEMROOT",
        "HIPPIUS_CONFIG",
        "HIPPIUS_PROFILE",
        "HIPPIUS_ACCOUNT",
        "HIPPIUS_PROJECT",
        "HIPPIUS_BILLING",
        "HIPPIUS_TOKEN",
        "HIPPIUS_TOKEN_ORIGIN",
        "HIPPIUS_API_URL",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command.args(["--json", "--no-input"]);
    if matches!(hipc, Cli::Canary(..)) {
        // A named profile can override the origin even without HIPPIUS_API_URL.
        command.args(["--api-url", "https://api.hippius.com"]);
    }
    command.args(args);
    let output = invoke(command, &label).await?;
    if let Cli::Canary(_, scope) = hipc {
        canary::check_response_scope(scope, args, &output)?;
    }
    // Even a serde diagnostic may contain provider data or a Compose fragment.
    serde_json::from_slice(&output)
        .map_err(|_| anyhow!("Hippius CLI {label} returned an unexpected response"))
}

async fn invoke(mut command: Command, label: &str) -> Result<Vec<u8>> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("Cannot start the Hippius CLI. Install the Hippius CLI and sign in first")?;
    let mut output = Vec::new();
    let seconds = if command.as_std().get_args().any(|a| a == "push-secrets") {
        360
    } else {
        30
    };
    let status = timeout(Duration::from_secs(seconds), async {
        let stdout = child
            .stdout
            .take()
            .context("Missing Hippius CLI output stream")?;
        let size = stdout
            .take(MAX_RESPONSE as u64 + 1)
            .read_to_end(&mut output)
            .await?;
        ensure!(
            size <= MAX_RESPONSE,
            "Hippius CLI {label} response too large"
        );
        Ok::<_, anyhow::Error>(child.wait().await?)
    })
    .await
    .with_context(|| format!("Hippius CLI {label} timed out"))??;
    ensure!(
        status.success(),
        "Hippius CLI {label} failed. Check sign-in, project and compute:read / billing:read permissions"
    );
    Ok(output)
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn capabilities(info: &Value) -> Result<()> {
    if info["enabled"] != true && info["reason"] == "not-available" {
        bail!("Hippius App Engine is not-available for this account and project. Ask Hippius to enable beta access and confirm a guest image");
    }
    ensure!(
        info["enabled"] == true,
        "Hippius App Engine access is disabled or unconfirmed"
    );
    let capabilities = info.get("capabilities").unwrap_or(info);
    for key in ["tls", "owner_secrets"] {
        ensure!(
            capabilities[key] == true,
            "App Engine did not confirm {key} support"
        );
    }
    ensure!(
        info["image_available"] == true,
        "App Engine did not confirm an available guest image"
    );
    Ok(())
}

#[derive(Deserialize)]
struct Quota {
    available: Value,
    runway: Runway,
}

// A missing field and explicit null have different meanings in provider records.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct Runway {
    gate: bool,
    hours: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    balance: Option<Box<RawValue>>,
    required_for_current: Option<Box<RawValue>>,
}

// hipc may return decimal credits as JSON numbers. Read the original digits
// so a balance one base unit short never rounds up.
fn credits(value: Option<&RawValue>) -> Result<u128> {
    let invalid = "Cannot confirm Hippius funding. Check billing:read access and compute quota";
    let raw = value.context(invalid)?.get();
    let amount = raw
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(raw);
    let (whole, fraction) = match amount.split_once('.') {
        Some((whole, fraction)) if (1..=18).contains(&fraction.len()) => (whole, fraction),
        Some(_) => bail!(invalid),
        None => (amount, ""),
    };
    ensure!(
        !whole.is_empty()
            && whole
                .bytes()
                .chain(fraction.bytes())
                .all(|b| b.is_ascii_digit()),
        invalid
    );
    format!("{whole}{fraction:0<18}").parse().context(invalid)
}

fn rate(value: &Value) -> Result<u128> {
    let invalid = "Unexpected Hippius hourly price in credit base units";
    if let Some(units) = value.as_u64() {
        return Ok(units.into());
    }
    value
        .as_str()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .context(invalid)?
        .parse()
        .context(invalid)
}

fn funding(runway: &Runway, prices: &Value) -> Result<()> {
    check_funding(runway, prices, false)
}

fn check_funding(runway: &Runway, prices: &Value, allow_hidden: bool) -> Result<()> {
    ensure!(
        prices.get("decimals").is_none_or(|d| d == 18),
        "Unexpected Hippius price precision"
    );
    let overflow = "Hippius funding requirement exceeds supported range";
    let hourly = rate(&prices["vm"]["small"])?
        .checked_add(rate(&prices["public_ip"])?)
        .context(overflow)?;
    ensure!(
        hourly > 0,
        "Cannot confirm a positive Small plus IPv4 hourly rate"
    );
    let raw = runway
        .balance
        .as_deref()
        .context("Hippius balance missing from quota. Check billing:read access")?;
    ensure!(
        runway.gate,
        "Hippius runway gate disabled. Cannot confirm funding requirements"
    );

    let hours = runway
        .hours
        .filter(|&h| h > 0)
        .context("Unknown Hippius runway hours")?;
    let current = credits(runway.required_for_current.as_deref())?;
    let required = hourly
        .checked_mul(hours.into())
        .and_then(|cost| cost.checked_add(current))
        .context(overflow)?;
    if raw.get() == "null" {
        ensure!(
            allow_hidden,
            "Hippius balance hidden. Select a billing:read profile to verify funding"
        );
        return Ok(());
    }
    let balance = credits(Some(raw))?;
    ensure!(
        balance >= required,
        "Insufficient Hippius balance for current usage plus this app and IPv4"
    );
    Ok(())
}

/// # Errors
/// Returns an error if any launch prerequisite cannot be confirmed.
pub async fn preflight(region: &str, name: Option<&str>) -> Result<()> {
    check(&Cli::Configured(executable().await?), region, name).await
}

async fn check(hipc: &Cli, region: &str, name: Option<&str>) -> Result<()> {
    ensure!(
        region.len() == 2 && region.bytes().all(|b| b.is_ascii_alphabetic()),
        "Specify a two-letter region from hippius compute regions"
    );
    if let Some(name) = name {
        check_name(name)?;
    }
    let region = region.to_ascii_uppercase();
    capabilities(&read(hipc, &["compute", "app-engine", "get"]).await?)?;
    index::check(hipc).await?;
    capacity(hipc, &region, name).await
}

async fn capacity(hipc: &Cli, region: &str, name: Option<&str>) -> Result<()> {
    let flavors: Value = read(hipc, &["compute", "flavors"]).await?;
    let small = flavors["items"]
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .find(|f| f["code"] == "small" && f["available"] == true)
        })
        .context("Small unavailable. Check hippius compute flavors")?;
    let cpu = small["vcpus"].as_u64().unwrap_or_default();
    let ram = small["memory_mb"].as_u64().unwrap_or_default();
    let disk = small["disk_gb"].as_u64().unwrap_or_default();
    ensure!(
        cpu >= 1 && ram >= 4096 && disk >= 40,
        "App Engine needs 1 vCPU, 4 GB RAM and 40 GB disk"
    );
    let placement: Value = read(
        hipc,
        &[
            "compute",
            "feasibility",
            "--flavor",
            "small",
            "--region",
            region,
        ],
    )
    .await?;
    ensure!(
        placement["region"] == region
            && placement["flavor"] == "small"
            && placement["feasible"] == true
            && placement["verdict"] == "yes",
        "Cannot confirm Small placement in {region}"
    );
    let ips: Value = read(
        hipc,
        &["compute", "public-ip", "availability", "--region", region],
    )
    .await?;
    ensure!(
        ips.get("region").is_none_or(|r| r == region)
            && ips["total_free"].as_u64().is_some_and(|n| n > 0),
        "No free public IPv4 confirmed in {region}"
    );
    let quota: Quota = read(hipc, &["compute", "quota"]).await?;
    for (resource, required) in [
        ("vms", 1),
        ("public_ips", 1),
        ("vcpus", cpu),
        ("memory_gb", ram.div_ceil(1024)),
        ("disk_gb", disk),
    ] {
        ensure!(
            quota.available[resource]
                .as_u64()
                .is_some_and(|n| n >= required),
            "Insufficient or unknown Hippius compute quota for {resource}"
        );
    }
    let prices = read(hipc, &["compute", "prices"]).await?;
    if matches!(hipc, Cli::Canary(..)) {
        canary::budget(&quota.runway, &prices)?;
    } else {
        funding(&quota.runway, &prices)?;
    }
    if let Some(name) = name {
        // hipc 0.25.1 only exposes --all on the generic GET for this route.
        #[derive(Deserialize)]
        struct App {
            name: String,
        }
        let apps: Vec<App> =
            read(hipc, &["api", "GET", "/compute/app-engine/apps/", "--all"]).await?;
        ensure!(
            !apps.iter().any(|app| app.name == name),
            "Hippius app name already in use. Check hippius compute app-engine apps list"
        );
    }
    Ok(())
}

pub(crate) fn check_vm_id(vm_id: &str) -> Result<()> {
    ensure!(
        (1..=64).contains(&vm_id.len())
            && !vm_id.starts_with('-')
            && vm_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "Invalid Hippius VM ID"
    );
    Ok(())
}

/// Returns false when a record contains no placement evidence.
///
/// # Errors
/// Reject conflicting fields and any placement outside the planned region.
pub fn confirms_region(
    expected: &str,
    placed_region: Option<&str>,
    region: Option<&str>,
) -> Result<bool> {
    let Some(actual) = placed_region.or(region) else {
        return Ok(false);
    };
    ensure!(
        actual.len() == 2
            && actual.bytes().all(|b| b.is_ascii_uppercase())
            && actual == expected
            && region.is_none_or(|value| value == actual),
        "Hippius placement disagrees with the planned region or has conflicting region fields"
    );
    Ok(true)
}

pub struct MatchedApp<'a> {
    hipc: Cli,
    name: String,
    expected_region: String,
    region_confirmed: bool,
    compose_sha256: String,
    public_ip: Option<std::net::Ipv4Addr>,
    vm_id: &'a str,
}

/// # Errors
/// Returns an error when the tracked app cannot be matched or read.
pub async fn match_app<'a>(
    vm_id: &'a str,
    worker: &crate::hosting::HippiusWorker,
) -> Result<MatchedApp<'a>> {
    match_app_with(
        &Cli::Configured(executable().await?),
        vm_id,
        &worker.app_name,
        &worker.compose_sha256,
        &worker.region,
    )
    .await
}

async fn match_app_with<'a>(
    hipc: &Cli,
    vm_id: &'a str,
    name: &str,
    compose_sha256: &str,
    expected_region: &str,
) -> Result<MatchedApp<'a>> {
    #[derive(Deserialize)]
    struct App {
        vm_id: String,
        name: String,
        placed_region: Option<String>,
        region: Option<String>,
        compose_sha256: String,
        #[serde(default, deserialize_with = "present")]
        compose: Option<String>,
        public_ip: Option<std::net::Ipv4Addr>,
    }
    check_vm_id(vm_id)?;
    check_name(name)?;
    ensure!(
        digest(compose_sha256),
        "Invalid tracked Hippius Compose digest"
    );
    let app: App = read(hipc, &["compute", "app-engine", "apps", "get", vm_id]).await?;
    ensure!(
        app.vm_id == vm_id
            && app.name == name
            && app.compose_sha256 == compose_sha256
            && app
                .compose
                .is_none_or(|s| hex::encode(Sha256::digest(s)) == compose_sha256),
        "Hippius VM ID, app name or Compose digest differs from the tracked worker"
    );
    Ok(MatchedApp {
        hipc: hipc.to_owned(),
        name: app.name,
        expected_region: expected_region.to_owned(),
        region_confirmed: confirms_region(
            expected_region,
            app.placed_region.as_deref(),
            app.region.as_deref(),
        )?,
        compose_sha256: app.compose_sha256,
        public_ip: app.public_ip,
        vm_id,
    })
}

impl MatchedApp<'_> {
    /// # Errors
    /// Returns an error if the Hippius CLI cannot read the runtime report.
    pub async fn runtime_report(&self) -> Result<String> {
        Ok(format!(
            "{} (unverified runtime report)",
            self.runtime_state().await?
        ))
    }

    async fn runtime_state(&self) -> Result<String> {
        let runtime: Runtime = read(
            &self.hipc,
            &["compute", "app-engine", "apps", "runtime", self.vm_id],
        )
        .await?;
        runtime.check(self.vm_id, &self.compose_sha256)?;
        let state = Some(runtime.evidence_state.as_str())
            .filter(|s| {
                matches!(
                    *s,
                    "awaiting-secrets" | "running" | "starting" | "stopped" | "failed"
                )
            })
            .unwrap_or("unknown");
        Ok(state.to_owned())
    }
}

/// # Errors
/// Returns an error if the tracked app cannot be matched or inspected.
pub async fn inspect(vm_id: &str, worker: &crate::hosting::HippiusWorker) -> Result<String> {
    if worker.canary.is_some() {
        let session = canary::Session::open(worker).await?;
        return session.report(worker, vm_id, false).await;
    }
    match_app(vm_id, worker).await?.runtime_report().await
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions check the mock results, while setup errors propagate"
)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_flags_and_unsafe_vm_ids() {
        for id in ["", "--yes", "vm/other", "vm 1", "vm-1\n", &"x".repeat(65)] {
            assert!(check_vm_id(id).is_err());
        }
    }

    #[test]
    fn disabled_beta_or_missing_capabilities_fail_closed() -> Result<()> {
        let mut info =
            json!({"enabled": true, "tls": true, "owner_secrets": true, "image_available": true});
        capabilities(&info)?;
        for key in ["enabled", "tls", "owner_secrets", "image_available"] {
            info[key] = json!("true");
            assert!(capabilities(&info).is_err());
            info[key] = json!(true);
        }
        let denied = json!({"enabled": false, "reason": "not-available", "private": "do-not-log"});
        let error = capabilities(&denied)
            .err()
            .context("disabled beta passed")?;
        assert!(error.to_string().contains("not-available"));
        assert!(!format!("{error:#}").contains("do-not-log"));
        Ok(())
    }

    #[test]
    fn hidden_balance_only_waives_the_balance_comparison() -> Result<()> {
        let prices = json!({"vm":{"small":"44000000000000000"},"public_ip":"5000000000000000"});
        let valid = json!({"gate":true,"hours":24,"balance":null,"required_for_current":0});
        let check = |v: &Value| -> Result<()> {
            check_funding(&serde_json::from_str(&v.to_string())?, &prices, true)
        };
        check(&valid)?;
        for (field, bad) in [
            ("required_for_current", json!(null)),
            ("required_for_current", json!("invalid")),
            (
                "required_for_current",
                json!("340282366920938463463.374607431768211455"),
            ),
            ("gate", json!(false)),
            ("hours", json!(0)),
            ("balance", json!(0)),
        ] {
            let mut v = valid.clone();
            v[field] = bad;
            ensure!(check(&v).is_err());
        }
        for field in ["required_for_current", "balance"] {
            let mut v = valid.clone();
            v.as_object_mut().context("test input")?.remove(field);
            ensure!(check(&v).is_err());
        }
        Ok(())
    }

    #[test]
    fn funding_checks_every_base_unit_and_rejects_overflow() -> Result<()> {
        let prices = json!({"vm": {"small": "40000000000000000"}, "public_ip": "5000000000000000"});
        let mut runway: Runway = serde_json::from_str(
            r#"{"gate":true,"hours":24,"balance":1.319999999999999999,"required_for_current":"0.24"}"#,
        )?;
        let error = funding(&runway, &prices)
            .err()
            .context("underfunded app passed")?;
        assert!(error.to_string().contains("Insufficient"));
        runway.balance = Some(RawValue::from_string("1.32".into())?);
        funding(&runway, &prices)?;
        assert!(funding(
            &runway,
            &json!({"vm":{"small":u128::MAX.to_string()}, "public_ip":"0"})
        )
        .is_err());
        runway.balance = None;
        assert!(funding(&runway, &prices)
            .err()
            .context("missing passed")?
            .to_string()
            .contains("missing"));
        let hidden: Runway = serde_json::from_str(
            r#"{"gate":true,"hours":24,"balance":null,"required_for_current":0}"#,
        )?;
        assert!(funding(&hidden, &prices)
            .err()
            .context("hidden passed")?
            .to_string()
            .contains("hidden"));
        runway.gate = false;
        assert!(funding(&runway, &prices).is_err());
        runway.balance = Some(RawValue::from_string("0".into())?);
        assert!(funding(&runway, &prices).is_err());
        runway.gate = true;
        assert!(funding(&runway, &json!({"vm":{"small":"0"}, "public_ip":"0"})).is_err());
        Ok(())
    }

    #[cfg(unix)]
    fn mock(dir: &tempfile::TempDir, body: &str) -> Result<Cli> {
        use std::{fs, os::unix::fs::PermissionsExt};
        let path = dir.path().join("hipc");
        let script = format!(
            r#"#!/bin/sh
[ "$1" = --json ] && [ "$2" = --no-input ] || exit 2
shift 2
{body}
"#
        );
        fs::write(&path, script)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Cli::Configured(path))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn preflight_reads_scoped_capacity_and_all_names() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let script = r#"case "$*" in
"compute app-engine get") echo '{"enabled":true,"capabilities":{"tls":true,"owner_secrets":true},"image_available":true}' ;;
"api GET /compute/app-engine/manifests/index-head.json") echo '{"schema":"hippius.app-image-index-head.v1","revoked":[],"entries_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signature_b64":"fixture"}' ;;
"compute flavors") echo '{"items":[{"code":"small","available":true,"vcpus":1,"memory_mb":4097,"disk_gb":40}]}' ;;
"compute feasibility --flavor small --region FR") echo '{"region":"FR","flavor":"small","feasible":true,"verdict":"yes"}' ;;
"compute public-ip availability --region FR") echo '{"total_free":1}' ;;
"compute quota") echo '{"available":{"vms":1,"public_ips":1,"vcpus":1,"memory_gb":5,"disk_gb":40},"runway":{"gate":true,"hours":24,"balance":"1.32","required_for_current":0.24}}' ;;
"compute prices") echo '{"vm":{"small":"40000000000000000"},"public_ip":"5000000000000000"}' ;;
"api GET /compute/app-engine/apps/ --all") echo '[{"name":"old"},{"name":"existing"}]' ;;
*) exit 2 ;;
esac"#;
        let hipc = mock(&dir, script)?;
        let error = check(&hipc, "fr", Some("new"))
            .await
            .err()
            .context("unsigned head passed")?;
        assert!(error.to_string().contains("release head"));
        capacity(&hipc, "FR", Some("new")).await?;
        let duplicate = capacity(&hipc, "FR", Some("existing"))
            .await
            .err()
            .context("duplicate passed")?;
        assert!(duplicate.to_string().contains("already in use"));
        let hipc = mock(
            &dir,
            &script.replace(r#""memory_gb":5"#, r#""memory_gb":4"#),
        )?;
        let quota = capacity(&hipc, "FR", None)
            .await
            .err()
            .context("quota passed")?;
        assert!(quota.to_string().contains("memory_gb"));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn inspect_matches_identity_before_reporting_a_limited_hint() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let hash = hex::encode(Sha256::digest("fixture"));
        let script = r#"case "$*" in
"compute app-engine apps get vm-1") echo '{"vm_id":"vm-1","name":"worker","compose_sha256":"HASH","compose":"fixture"}' ;;
"compute app-engine apps runtime vm-1") echo '{"evidence_state":"awaiting-secrets","private":"do-not-log"}' ;;
*) exit 2 ;;
esac"#.replace("HASH", &hash);
        let hipc = mock(&dir, &script)?;
        let app = match_app_with(&hipc, "vm-1", "worker", &hash, "NL").await?;
        let state = app.runtime_report().await?;
        assert_eq!(state, "awaiting-secrets (unverified runtime report)");
        assert!(match_app_with(&hipc, "vm-1", "other", &hash, "NL")
            .await
            .is_err());
        assert!(
            match_app_with(&hipc, "vm-1", "worker", &"a".repeat(64), "NL")
                .await
                .is_err()
        );
        let hipc = mock(
            &dir,
            &script.replace(r#""vm_id":"vm-1""#, r#""vm_id":"vm-2""#),
        )?;
        assert!(match_app_with(&hipc, "vm-1", "worker", &hash, "NL")
            .await
            .is_err());
        let hipc = mock(&dir, &script.replace("fixture", "changed"))?;
        assert!(match_app_with(&hipc, "vm-1", "worker", &hash, "NL")
            .await
            .is_err());
        let hipc = mock(&dir, &script.replace("awaiting-secrets", "do-not-log"))?;
        let app = match_app_with(&hipc, "vm-1", "worker", &hash, "NL").await?;
        assert_eq!(
            app.runtime_report().await?,
            "unknown (unverified runtime report)"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn subprocess_errors_are_redacted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for body in [
            "echo do-not-log >&2; echo do-not-log; exit 1",
            "echo do-not-log",
            r#"echo '{"runway":{"gate":"do-not-log"}}'"#,
        ] {
            let hipc = mock(&dir, body)?;
            let error = read::<Quota>(&hipc, &["compute", "quota"])
                .await
                .err()
                .context("bad output passed")?;
            assert!(!format!("{error:#}").contains("do-not-log"));
        }
        Ok(())
    }
}
