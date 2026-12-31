use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use anyhow::{anyhow, bail, ensure, Context as _, Result};
use rustix::fd::OwnedFd;
use rustix::fs::{open, openat, statat, AtFlags, Dir, FileType, Mode as FileMode, OFlags};

use super::{direct_providers, validate_secret_names, Mode, NODE_SECRET};
use crate::env_rules::{env_value_to_write, ENV_VALUE_RULES};
use crate::{envoy_render, slots};

mod envoy;

const TEST_NODE: &str = "synthetic-hippius-node";
const TEST_KEY: &str = "synthetic-hippius-openai";
const TESTNET_BENCHMARK: &str = "test-benchmark.saygm.com";

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "temporary mounts use fallible setup and explicit test assertions"
)]
#[expect(clippy::expect_used, reason = "assert rejection of malformed fixtures")]
mod tests;

/// # Errors
/// Only synthetic testnet fixtures can launch a mock-only Envoy.
pub fn run(mode: Mode) -> Result<()> {
    let templates = if mode == Mode::Pilot {
        // The private bootstrap stages the pinned package beside this executable.
        ensure!(
            std::env::current_exe()? == Path::new("/tmp/gm/gmcli"),
            "expected the isolated pilot package"
        );
        let parent = Path::new("/tmp/gm").symlink_metadata()?;
        ensure!(
            parent.is_dir()
                && parent.mode() & 0o7777 == 0o700
                && parent.uid() == rustix::process::geteuid().as_raw(),
            "unsafe pilot directory"
        );
        Path::new("/tmp/gm/envoy-config")
    } else {
        Path::new("/etc/envoy")
    };
    start(std::env::vars_os(), Path::new("/run"), templates, mode)
}

fn start(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
    run_dir: &Path,
    templates: &Path,
    mode: Mode,
) -> Result<()> {
    let (benchmark, names) = measured_inputs(vars)?;
    let names = names.split(',').collect::<Vec<_>>();
    validate_secret_names(&names)?;
    let directory = open_secrets(run_dir, &names)?;
    let base = assemble(&directory, &names, benchmark, templates, mode)?;
    if mode != Mode::Disabled {
        return envoy::launch_local(base, mode);
    }
    envoy::configure(base, Mode::Disabled)?;
    bail!("Hippius serving disabled: attestation and HTTP/2 transport are unverified")
}

fn measured_inputs(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<(&'static str, String)> {
    let mut network = None;
    let mut names = None;
    for (name, value) in vars {
        match name.to_str() {
            Some("GM_NETWORK") => ensure!(network.replace(value).is_none(), "duplicate GM_NETWORK"),
            Some("GM_HIPPIUS_SECRET_NAMES") => ensure!(
                names.replace(value).is_none(),
                "duplicate GM_HIPPIUS_SECRET_NAMES"
            ),
            Some(key) if ENV_VALUE_RULES.iter().any(|rule| rule.name == key) => {
                bail!("Hippius refuses inherited {key}; supply owner secrets only")
            }
            _ => {}
        }
    }
    let benchmark = match network.as_ref().and_then(|v| v.to_str()) {
        Some("mainnet") => "benchmark.saygm.com",
        Some("testnet") => TESTNET_BENCHMARK,
        _ => bail!("GM_NETWORK must be mainnet or testnet"),
    };
    let names = names
        .and_then(|v| v.into_string().ok())
        .context("missing or invalid GM_HIPPIUS_SECRET_NAMES")?;
    Ok((benchmark, names))
}

fn open_secrets(run_dir: &Path, names: &[&str]) -> Result<OwnedFd> {
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let run = open(run_dir, flags | OFlags::RDONLY, FileMode::empty()).context("open /run")?;
    let directory = match openat(&run, "secrets", flags | OFlags::RDONLY, FileMode::empty()) {
        Ok(directory) => directory,
        // Owner delivery uses 0711 root:root. An unprivileged user can look up measured
        // names but cannot enumerate the mount. Never open an unlisted secret.
        #[cfg(target_os = "linux")]
        Err(rustix::io::Errno::ACCESS) => {
            let directory = openat(&run, "secrets", flags | OFlags::PATH, FileMode::empty())?;
            for rule in ENV_VALUE_RULES {
                if !names.contains(&rule.name) {
                    ensure!(
                        matches!(
                            statat(&directory, rule.name, AtFlags::SYMLINK_NOFOLLOW),
                            Err(rustix::io::Errno::NOENT)
                        ),
                        "unexpected secret in /run/secrets"
                    );
                }
            }
            return Ok(directory);
        }
        Err(error) => return Err(error).context("open /run/secrets"),
    };
    for entry in Dir::read_from(&directory)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        ensure!(
            name == b"." || name == b".." || names.iter().any(|allowed| name == allowed.as_bytes()),
            "unexpected secret in /run/secrets"
        );
    }
    Ok(directory)
}

fn read_secret(directory: &OwnedFd, name: &str) -> Result<String> {
    let rule = ENV_VALUE_RULES
        .iter()
        .find(|rule| rule.name == name)
        .context("missing secret rule")?;
    let stat = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
        .with_context(|| format!("missing {name}"))?;
    ensure!(
        FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
        "{name} must be a regular file"
    );
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = File::from(
        openat(directory, name, flags, FileMode::empty())
            .with_context(|| format!("open {name}"))?,
    );
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o222 == 0,
        "{name} must be a read-only regular file with one link"
    );
    let limit = rule.max_len as u64;
    ensure!(
        (1..=limit).contains(&meta.len()),
        "{name} is empty or oversized"
    );
    let mut value = String::new();
    file.take(limit + 1)
        .read_to_string(&mut value)
        .with_context(|| format!("read {name} as UTF-8"))?;
    ensure!(
        value.len() as u64 == meta.len(),
        "{name} changed during read"
    );
    ensure!(
        env_value_to_write(name, &value)? == value,
        "{name} must use exact key separators"
    );
    Ok(value)
}

fn assemble(
    directory: &OwnedFd,
    names: &[&str],
    benchmark: &str,
    templates: &Path,
    mode: Mode,
) -> Result<serde_json::Value> {
    let local_test = mode != Mode::Disabled;
    if local_test {
        ensure!(
            benchmark == TESTNET_BENCHMARK && names == [NODE_SECRET, "OPENAI_API_KEY"],
            "local test requires testnet and the fixed synthetic secret names"
        );
    }
    let node = read_secret(directory, NODE_SECRET)?;
    ensure!(
        match mode {
            Mode::Disabled => true,
            Mode::Local => node == TEST_NODE,
            Mode::Pilot | Mode::Canary => node
                .strip_prefix("gm-pilot-")
                .is_some_and(|suffix| suffix.len() == 64
                    && suffix.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))),
        },
        "expected synthetic node fixture"
    );
    let mut inputs = BTreeMap::new();
    for (provider, name) in direct_providers().filter(|(_, key)| names.contains(key)) {
        let key = read_secret(directory, name)?;
        ensure!(
            !local_test || key == TEST_KEY,
            "expected synthetic key fixture"
        );
        let slots = slots::parse_key_slots(provider.as_str(), &key, &node)?;
        let ids = slots.into_iter().map(|slot| slot.id).collect::<Vec<_>>();
        inputs.insert(
            format!("GM_{}_SLOT_IDS", provider.as_str().to_ascii_uppercase()),
            ids.join(";"),
        );
    }
    inputs.insert("GM_NODE_SECRET".to_owned(), node);
    inputs.insert("GM_BENCHMARK_HOST".to_owned(), benchmark.to_owned());
    let selections = BTreeMap::from([
        ("amazon".to_owned(), "none".to_owned()),
        ("anthropic".to_owned(), "direct".to_owned()),
        ("openai".to_owned(), "direct".to_owned()),
    ]);
    // Parser diagnostics may contain text after secret substitution.
    envoy_render::assemble(templates, &selections, &|name| inputs.get(name).cloned())
        .map_err(|_| anyhow!("Hippius Envoy template validation failed"))
}
