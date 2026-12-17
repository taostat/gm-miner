//! The on-chain compose allow-list of a dstack app.
//!
//! Each dstack app is a contract on its KMS's chain whose
//! `allowedComposeHashes(bytes32)` lists the compose hashes its owner
//! approved. The verifier asks [`ComposeAllowList`] about the measured hash;
//! the caller performs the `eth_call`.

use async_trait::async_trait;

use crate::phala_verify::{hex_array, rejected, App, PhalaError};

/// How long an allow-list answer covers a cached session, in seconds.
pub const ALLOW_LIST_TTL: u64 = 300;

/// A chain that holds dstack app contracts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chain {
    /// Base mainnet.
    Base,
    /// Ethereum mainnet.
    Ethereum,
}

impl Chain {
    /// The EIP-155 chain id.
    #[must_use]
    pub const fn id(self) -> u64 {
        match self {
            Self::Base => 8453,
            Self::Ethereum => 1,
        }
    }
}

/// Is `compose_hash` allowed by the app contract `app_id` on `chain`?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComposeQuery {
    /// Chain of the app contract.
    pub chain: Chain,
    /// App contract address.
    pub app_id: [u8; 20],
    /// Measured compose hash, the `bytes32` argument.
    pub compose_hash: [u8; 32],
}

/// Answers [`ComposeQuery`] from the app contract's
/// `allowedComposeHashes(bytes32)`.
#[async_trait]
pub trait ComposeAllowList: Sync {
    /// The contract's answer.
    ///
    /// # Errors
    ///
    /// Any failure to obtain the answer; verification then fails.
    async fn is_allowed(&self, query: &ComposeQuery) -> anyhow::Result<bool>;
}

/// Require `app`'s contract to allow `compose_hash`.
///
/// # Errors
///
/// Rejects a hash the contract does not allow; a failed lookup is
/// [`PhalaError::Unavailable`].
pub(crate) async fn require_allowed(
    allow_list: &dyn ComposeAllowList,
    app: &App,
    compose_hash: [u8; 32],
) -> Result<(), PhalaError> {
    let query = ComposeQuery {
        chain: app.chain,
        app_id: hex_array("app id", app.id)?,
        compose_hash,
    };
    let compose = hex::encode(compose_hash);
    match allow_list.is_allowed(&query).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(rejected(format_args!(
            "app {} does not allow compose hash {compose}",
            app.id
        ))),
        Err(error) => Err(PhalaError::Unavailable(format!(
            "compose allow-list lookup for app {} failed: {error:#}",
            app.id
        ))),
    }
}
