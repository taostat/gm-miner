use anyhow::{ensure, Result};
use strum::IntoEnumIterator as _;

use crate::{config::ProviderKeys, types::Provider};

#[cfg(unix)]
mod runtime;
#[cfg(unix)]
pub use runtime::run;

const NODE_SECRET: &str = "GM_NODE_SECRET";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Disabled,
    Local,
    Pilot,
    Canary,
}

fn direct_providers() -> impl Iterator<Item = (Provider, &'static str)> {
    let keys = ProviderKeys::default();
    Provider::iter().filter_map(move |provider| {
        let (name, _) = keys.direct_key(&provider)?;
        Some((provider, name))
    })
}

// Cloud selectors need additional verification gates and cannot be selected by a secret.
pub fn secret_names() -> impl Iterator<Item = &'static str> {
    std::iter::once(NODE_SECRET).chain(direct_providers().map(|(_, name)| name))
}

pub(crate) fn validate_secret_names(names: &[&str]) -> Result<()> {
    ensure!(
        names.windows(2).all(|pair| pair[0] < pair[1]),
        "Hippius secret names must be distinct and sorted"
    );
    ensure!(
        names
            .iter()
            .all(|name| secret_names().any(|allowed| allowed == *name)),
        "unsupported Hippius secret name; only GM_NODE_SECRET and direct provider keys are allowed"
    );
    ensure!(
        names.contains(&NODE_SECRET),
        "Hippius requires GM_NODE_SECRET"
    );
    ensure!(
        names.len() >= 2,
        "Hippius requires at least one direct provider key"
    );
    Ok(())
}

/// # Errors
/// The owner secret mounts require Unix file descriptors.
#[cfg(not(unix))]
pub fn run(_mode: Mode) -> Result<()> {
    anyhow::bail!("Hippius startup requires a Unix container")
}
