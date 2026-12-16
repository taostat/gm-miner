//! Verifier library for Phala Confidential AI served through `api.redpill.ai`.
//!
//! Three documents are verified in order, each against the result of the one
//! before:
//!
//! 1. [`GatewayReport`]: the gateway's ACI attestation for our nonce
//!    attests its workload keyset. The result is valid only for requests sent
//!    on a connection with the attested TLS key, for [`gateway::GATEWAY_TTL`].
//! 2. [`receipt::verify_receipt`]: a receipt signed by that keyset covers
//!    exactly the request and response bytes, and names the upstream session
//!    the gateway verified for the requested model.
//! 3. [`session::Session`]: that session's model CVM is a measured dstack CVM
//!    of one of the model's approved apps, serving the model's pinned weights on
//!    attested GPUs, bound to the session's TLS key and nonce.
//!
//! The gateway and model CVMs must run a compose hash that their app contract
//! allows on chain. The caller answers that lookup through
//! [`ComposeAllowList`]; nothing else here performs I/O. A
//! [`VerifiedSession`] may be cached by session id and reused for later
//! receipts through [`VerifiedSession::covers`], whose [`CoverageError`]
//! says whether to refresh the allow-list answer, verify the session again,
//! or reject the receipt.

mod allow_list;
mod cvm;
mod event_log;
pub mod gateway;
pub mod receipt;
pub mod session;
mod weights;

#[cfg(test)]
pub(crate) mod tests;

pub use allow_list::{Chain, ComposeAllowList, ComposeQuery, ALLOW_LIST_TTL};
pub use gateway::{GatewayInputs, GatewayReport, VerifiedGateway};
pub use receipt::{verify_receipt, ReceiptExpectation, VerifiedReceipt};
pub use session::{CoverageError, Session, SessionInputs, VerifiedSession};

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::phala_verify::weights::{Adapter, Weights};
use crate::strict_json::parse_unique_json;

/// The gateway host inference and attestation go to.
pub const GATEWAY_HOST: &str = "api.redpill.ai";

/// Why Phala evidence did not verify. Every variant fails closed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PhalaError {
    /// A document does not parse or lacks a field.
    #[error("malformed Phala evidence: {0}")]
    Malformed(String),
    /// A check failed; the text names it.
    #[error("Phala evidence rejected: {0}")]
    Rejected(String),
    /// A lookup the verdict depends on failed; the same evidence may verify
    /// once it succeeds.
    #[error("Phala verification unavailable: {0}")]
    Unavailable(String),
}

pub(crate) fn malformed(detail: impl std::fmt::Display) -> PhalaError {
    PhalaError::Malformed(detail.to_string())
}

pub(crate) fn rejected(detail: impl std::fmt::Display) -> PhalaError {
    PhalaError::Rejected(detail.to_string())
}

/// Run a CPU-bound `check` off the async workers, with
/// [`crate::upstream_proxy::blocking`].
pub(crate) async fn off_runtime<T: Send + 'static>(
    check: impl FnOnce() -> Result<T, PhalaError> + Send + 'static,
) -> Result<T, PhalaError> {
    crate::upstream_proxy::blocking(move || Ok(check()))
        .await
        .unwrap_or_else(|error| Err(PhalaError::Unavailable(format!("{error:#}"))))
}

/// Decode a fixed-length hex field.
///
/// # Errors
///
/// Returns [`PhalaError::Malformed`] naming `field`.
pub(crate) fn hex_array<const N: usize>(field: &str, value: &str) -> Result<[u8; N], PhalaError> {
    hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| malformed(format_args!("{field} is not {N} hex bytes")))
}

/// Parse strict JSON into `T`.
///
/// # Errors
///
/// Returns [`PhalaError::Malformed`] naming `field`.
pub(crate) fn parse_json<T: DeserializeOwned>(field: &str, bytes: &[u8]) -> Result<T, PhalaError> {
    let value =
        parse_unique_json(bytes).map_err(|error| malformed(format_args!("{field}: {error}")))?;
    from_json(field, value)
}

/// Deserialize a parsed JSON value into `T`.
///
/// # Errors
///
/// Returns [`PhalaError::Malformed`] naming `field`.
pub(crate) fn from_json<T: DeserializeOwned>(field: &str, value: Value) -> Result<T, PhalaError> {
    serde_json::from_value(value).map_err(|error| malformed(format_args!("{field}: {error}")))
}

/// A dstack app: its on-chain contract and the KMS its CVMs must measure.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct App {
    chain: Chain,
    /// The app contract address as lowercase hex, also the measured `app-id`.
    id: &'static str,
    /// The KMS the CVM must measure as its key provider.
    kms: Kms,
}

/// A published Phala KMS: its `slug` and CA `SubjectPublicKeyInfo` hex, as
/// `GET cloud-api.phala.network/api/v1/kms` listed them on 2026-12-15
/// (`references/phala/kms-2026-12-15.json`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Kms {
    slug: &'static str,
    ca_pubkey: &'static str,
}

const BASE_KMS: Kms = Kms {
    slug: "base",
    ca_pubkey: concat!(
        "3059301306072a8648ce3d020106082a8648ce3d030107034200048bf84f5291",
        "1056474c207cb50b4e8010d984f8975ea57b8f0c8b17502181c283e93a68a986",
        "4ad19f629508cc699f125be3871ec2e26ab0597e5bca4e29b7425f",
    ),
};

const FAST_ETH_KMS: Kms = Kms {
    slug: "fast-eth",
    ca_pubkey: concat!(
        "3059301306072a8648ce3d020106082a8648ce3d03010703420004ea1c6e8bc8",
        "84ba04d64ca8ffe6ceb7d9e23d8e85fb261f31e31dd60bde7a28181ce327c698",
        "9d3263a2ca9abbe81dfa218dd7027df22eab479176396b0f4c637e",
    ),
};

/// The `private-ai-gateway` app behind [`GATEWAY_HOST`].
pub(crate) const GATEWAY_APP: App = App {
    chain: Chain::Base,
    id: "89c51ab856bee41efe78c40309a4deb277a02a0f",
    kms: BASE_KMS,
};

/// A model served through the gateway.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Target {
    /// The model id requested from the gateway and named in the receipt.
    model: &'static str,
    /// The engine's `--served-model-name`.
    served_model_name: &'static str,
    /// The apps approved to serve the model; never empty.
    apps: &'static [App],
    base: Weights,
    adapter: Option<Adapter>,
}

impl Target {
    /// The model the gateway's upstream check names: the served model name,
    /// then `:` and the adapter name when an adapter serves the target.
    fn canonical_model_id(&self) -> String {
        match &self.adapter {
            Some(adapter) => format!("{}:{}", self.served_model_name, adapter.name),
            None => self.served_model_name.to_owned(),
        }
    }
}

/// `apps`, refused at compile time when empty.
const fn approved(apps: &'static [App]) -> &'static [App] {
    assert!(!apps.is_empty(), "a model needs at least one approved app");
    apps
}

const fn model_app(id: &'static str) -> App {
    App {
        chain: Chain::Ethereum,
        id,
        kms: FAST_ETH_KMS,
    }
}

/// The closed model list.
pub(crate) const TARGETS: [Target; 4] = [
    Target {
        model: "phala/glm-5.3-uncensored",
        served_model_name: "z-ai/glm-5.3",
        apps: approved(&[model_app("76e3ab15bbe919d7e3080b5fdcb71dcaeac23926")]),
        base: Weights::new(
            "nvidia/GLM-5.3-NVFP4",
            "e3b8f9f2fad29727dfa95e766c5cac18ea1414bf",
        ),
        adapter: Some(Adapter {
            name: "unc",
            weights: Weights::new(
                "PhalaCloud/GLM-5.3-NVFP4-Uncensored-LoRA",
                "3b7a044bf47f4dc3f0d6488a959580a5830a28ec",
            ),
        }),
    },
    Target {
        model: "phala/qwen4-35b-a3b-uncensored",
        served_model_name: "qwen/qwen4-35b-a3b",
        apps: approved(&[
            model_app("12af0aa4f9c0a4ec8564cdbca7479cbf04c5ea97"),
            model_app("bb3828ddb275bc5f05802b9b5f9a881539f441c1"),
        ]),
        base: Weights::new(
            "RadixArk/Qwen4-35B-A3B-NVFP4",
            "b5e5f103d0413640b83981af5b9cb932fd0e6d53",
        ),
        adapter: Some(Adapter {
            name: "unc-r3-b718109a",
            weights: Weights::new(
                "PhalaCloud/Qwen4-35B-A3B-Uncensored-LoRA",
                "80ad191424c8842981723b66fe1c789f1946b8a9",
            )
            .in_subdirectory("unc-r3-b718109a"),
        }),
    },
    Target {
        model: "phala/gemma-4-26b-a4b-uncensored",
        served_model_name: "phala/gemma-4-26b-a4b-uncensored",
        apps: approved(&[model_app("f98e0d68ad168190908917062851300216e2c3ca")]),
        base: Weights::new(
            "cloud19/gemma-4-26B-A4B-it-heretic-FP8-Static",
            "0e75c5c353f6df6eae211788ec9563c4f65676da",
        ),
        adapter: None,
    },
    Target {
        model: "phala/deepseek-v4.1-flash-1017-uncensored",
        served_model_name: "deepseek/deepseek-v4.1-flash-1017",
        apps: approved(&[model_app("39bf9b58f61c110aac2638534ac7d2b4c4834b50")]),
        base: Weights::new(
            "deepseek-ai/DeepSeek-V4.1-Flash-1017",
            "08c8657f02291e11b6f6b63e0e16014f8e748518",
        ),
        adapter: Some(Adapter {
            name: "unc",
            weights: Weights::new(
                "PhalaCloud/DeepSeek-V4.1-Flash-1017-Uncensored-LoRA",
                "1ae3dff723bf5278a86beeb759591671cb8d9a1a",
            ),
        }),
    },
];

/// The model ids the verifier serves, as requested from the gateway.
#[must_use]
pub fn models() -> [&'static str; TARGETS.len()] {
    TARGETS.each_ref().map(|target| target.model)
}

/// The target served as `model`, if any.
pub(crate) fn target(model: &str) -> Option<&'static Target> {
    TARGETS.iter().find(|target| target.model == model)
}
