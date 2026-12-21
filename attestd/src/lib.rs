//! gm miner attestation server library.
//!
//! Serves `GET /attestation/info` with a fresh Intel TDX quote fetched
//! from the dstack guest agent. Runs as a small HTTP server alongside
//! Envoy inside the miner's TEE container; Envoy routes the single
//! `/attestation/info` path to it.
//!
//! The wire contract is `gm/docs/contracts/gateway-attestation-info.md`
//! — the same one the gm gateway's attestation surface produces, so the
//! registry's single attestation checker verifies both services.

mod attested_pool;
mod bedrock_bindings;
pub mod bedrock_mantle;
pub mod bedrock_runtime;
pub mod bedrock_runtime_verify;
pub mod chutes_verify;
pub mod eventlog;
mod gateway_contract;
pub mod identity;
pub mod info;
mod jcs;
pub mod keypair;
pub mod kubetee_verify;
mod mantle_rejection;
pub mod near_verify;
pub mod phala_verify;
pub mod provider;
pub mod ratls;
pub mod report_data;
#[cfg(test)]
mod test_support;
use gm_bedrock_verify::strict_json;
pub mod tee_evidence;
pub mod upstream_proxy;
mod usage;

pub use identity::validate_miner_id;
pub use info::{attestation_info, AppState, AttestationInfoQuery};
pub use keypair::SigningKeypair;
pub use provider::{
    AttestationError, AttestationInfo, AttestationProvider, ConcurrencyLimited,
    DstackAttestationProvider, TcbStatus, MAX_CONCURRENT_QUOTES,
};
pub use ratls::{provision as provision_ratls, RatlsError, RatlsPaths};
pub use report_data::compute_report_data;
