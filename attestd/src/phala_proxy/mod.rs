//! The loopback verification proxy for Phala Confidential AI models served
//! through `api.redpill.ai`.
//!
//! Each gateway connection is attested for a fresh nonce before a request is
//! sent on it, and is used only while that result covers it; evidence
//! fetched after it lapses first re-attests the same connection. Every response
//! is held until the gateway's signed receipt for exactly the request and
//! response bytes verifies, together with the model session it names; a
//! stream passes its content as it arrives and holds only its usage and
//! `[DONE]`. Verified sessions are cached by id and re-checked through the
//! verifier's coverage rules.

pub mod error;
pub mod forward;
pub mod link;
pub mod live;
pub mod rpc;
pub mod sessions;
pub mod tail;

#[cfg(test)]
mod tests;

pub use error::ProxyError;
pub use forward::PhalaProxy;
pub use live::LiveGateway;

/// The name the proxy's logs and error bodies use.
pub const PROVIDER: &str = "Redpill";
/// Where the proxy listens; Envoy's `redpill_verify_proxy` cluster points here.
pub const BIND_ADDR: &str = "127.0.0.1:8086";
/// Header carrying the upstream model id Envoy selected for this request.
pub const SELECTOR_HEADER: &str = "x-gm-upstream-model";
pub const CHAT_COMPLETIONS: &str = "/v1/chat/completions";
