//! Verifier library for Phala Confidential AI served through `api.redpill.ai`.
//!
//! Three documents are verified, each by a pure function of its bytes, the
//! Intel collateral and the time:
//!
//! 1. [`gateway::verify_gateway`]: the gateway's ACI attestation for our nonce
//!    attests its workload keyset, receipt key and TLS key.
//! 2. [`receipt::verify_receipt`]: the gateway signed a receipt for exactly
//!    the request and response bytes, naming the upstream session it verified
//!    for the target model.
//! 3. [`session::Session`]: that session's model CVM is a measured dstack CVM
//!    running an allow-listed compose on attested Blackwell GPUs, bound to the
//!    session's TLS key and nonce.
//!
//! Nothing here performs I/O; the caller fetches the documents, collateral
//! and NVIDIA NRAS verdicts.

mod cvm;
pub mod error;
mod event_log;
pub mod gateway;
mod jcs;
mod kms;
pub mod receipt;
mod references;
pub mod session;

#[cfg(test)]
mod tests;

pub use error::PhalaError;
pub use gateway::{verify_gateway, GatewayEvidence, VerifiedGateway};
pub use receipt::{verify_receipt, ReceiptExpectation, VerifiedReceipt};
pub use session::{Session, SessionInputs, VerifiedSession};

/// The gateway host inference and attestation go to.
pub const GATEWAY_HOST: &str = "api.redpill.ai";
/// The one endpoint receipts are accepted for.
pub const CHAT_COMPLETIONS: &str = "/v1/chat/completions";
/// The only session verifier accepted: Phala's direct model CVM attestation.
pub const VERIFIER_ID: &str = "private-ai-verifier/phala-direct/v1";

/// Reviewed `private-ai-gateway` releases, by measured compose hash.
pub const GATEWAY_COMPOSE_HASHES: [&str; 1] =
    ["86024c7ab23ad594a0dd03dbb89868e028b048f6819f6863c03c7f15acefacc1"];

/// A model served through the gateway.
#[derive(Debug, PartialEq, Eq)]
pub struct Target {
    /// The model id requested from the gateway and named in the receipt.
    pub model: &'static str,
    /// The id the gateway's upstream check names for the model CVM.
    pub canonical_model_id: &'static str,
    /// Reviewed model CVM releases, by measured compose hash.
    pub compose_hashes: &'static [&'static str],
}

/// The closed model list.
pub const TARGETS: [Target; 4] = [
    Target {
        model: "phala/glm-5.3-uncensored",
        canonical_model_id: "z-ai/glm-5.3:unc",
        compose_hashes: &["e3197fa1ca243102abea20c040e2e8260b14cecb94558f5d26c29d620361bd3f"],
    },
    Target {
        model: "phala/qwen4-35b-a3b-uncensored",
        canonical_model_id: "qwen/qwen4-35b-a3b:unc-r3-b718109a",
        compose_hashes: &["4e949f07e9bf840113b95bb95273b795b32d7aa0b48acc8c7e9cbdb4153412de"],
    },
    Target {
        model: "phala/gemma-4-26b-a4b-uncensored",
        canonical_model_id: "phala/gemma-4-26b-a4b-uncensored",
        compose_hashes: &["921aec1a612a86b4cb58ade62a6da94f8cb579de60718e9fce2a192e706453d9"],
    },
    Target {
        model: "phala/deepseek-v4.1-flash-1017-uncensored",
        canonical_model_id: "deepseek/deepseek-v4.1-flash-1017:unc",
        compose_hashes: &["4727f9daa8304c86a8280fecd003d26ce5458a23c72da2e23495b9242fd4ccd2"],
    },
];

/// The target served as `model`, if any.
#[must_use]
pub fn target(model: &str) -> Option<&'static Target> {
    TARGETS.iter().find(|target| target.model == model)
}
