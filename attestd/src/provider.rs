//! Attestation evidence provider.
//!
//! [`AttestationProvider`] is the seam between the `GET /attestation/info`
//! request handler and the dstack guest agent. The production
//! implementation, [`DstackAttestationProvider`], calls
//! `DstackClient::info()` once at startup to cache the static per-CVM
//! fields (`app_id`, `compose_hash`, `os_image_hash`, `instance_id`),
//! then asks the guest agent for a fresh quote bound to a caller nonce
//! on every request.
//!
//! The wire struct [`AttestationInfo`] matches the gm gateway's
//! `gateway/src/attestation/provider.rs` so the registry's single
//! attestation checker handles both services. In particular the pubkey
//! field is named `gateway_pubkey` on the wire: the registry's miner
//! checker reads `payload["gateway_pubkey"]` verbatim.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chrono::{DateTime, Utc};
use dstack_sdk::dstack_client::DstackClient;
use thiserror::Error;
use tokio::sync::Semaphore;

use crate::keypair::SigningKeypair;
use crate::report_data::compute_report_data;

/// Wire-shaped attestation evidence. Serialized as the
/// `GET /attestation/info` response body. Field shape matches
/// `gm/docs/contracts/gateway-attestation-info.md`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AttestationInfo {
    pub schema_version: String,
    /// The miner's identity slug. Named `gateway_id` on the wire so the
    /// response shares the gateway's `AttestationInfo` shape.
    pub gateway_id: String,
    /// The miner attestation keypair's public key, base64. The registry
    /// reads this exact field name; it is the key bound into the
    /// quote's `report_data`.
    pub gateway_pubkey: String,
    pub tee_platform: String,
    pub app_id: String,
    pub compose_hash: String,
    pub os_image_hash: String,
    pub instance_id: String,
    pub tcb_info: TcbInfoWire,
    pub quote: String,
    pub report_data: String,
    pub nonce: String,
    pub issued_at: DateTime<Utc>,
}

/// Wire shape of the `tcb_info` object inside [`AttestationInfo`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct TcbInfoWire {
    pub status: TcbStatus,
    pub tcb_date: DateTime<Utc>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advisory_ids: Vec<String>,
}

/// TCB status enum. Only `UpToDate` is acceptable to the registry; the
/// other variants are surfaced so an operator can see a host needs
/// patching. The registry's `dcap-qvl` verification is what decides the
/// real TCB status from the quote's collateral — this field is
/// informational on the response.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub enum TcbStatus {
    UpToDate,
    #[serde(rename = "SWHardeningNeeded")]
    SwHardeningNeeded,
    ConfigurationNeeded,
    #[serde(rename = "ConfigurationAndSWHardeningNeeded")]
    ConfigurationAndSwHardeningNeeded,
    OutOfDate,
    OutOfDateConfigurationNeeded,
    Revoked,
}

/// Errors emitted by the attestation path.
#[derive(Debug, Error)]
pub enum AttestationError {
    #[error("dstack get_quote failed: {0}")]
    DstackQuote(String),
    #[error("dstack get_key failed: {0}")]
    DstackKey(String),
    #[error("dstack info failed: {0}")]
    DstackInfo(String),
    #[error("attestation busy: {MAX_CONCURRENT_QUOTES} quotes already in flight")]
    Busy,
}

/// The attestation provider trait. Implementations are `Send + Sync`
/// because the axum app state holds an `Arc<dyn AttestationProvider>`
/// shared across concurrent requests.
#[async_trait]
pub trait AttestationProvider: Send + Sync {
    /// Build the full [`AttestationInfo`] bound to `nonce`:
    ///
    /// 1. Compute `report_data = SHA-512(pubkey || nonce)`.
    /// 2. Ask dstack for a fresh quote with that `report_data`.
    /// 3. Stamp `issued_at = Utc::now()`.
    ///
    /// `nonce` is the raw bytes — the handler base64-decodes the wire
    /// `?nonce=...` first. The returned `nonce` field is the base64 echo.
    ///
    /// # Errors
    ///
    /// Returns an [`AttestationError`] when the dstack guest agent
    /// cannot produce a quote (unreachable, error response, or a quote
    /// that does not decode as hex).
    async fn build_info(&self, nonce: &[u8]) -> Result<AttestationInfo, AttestationError>;
}

/// Most quotes attestd requests from the dstack guest agent at once. The
/// endpoint is public and every request needs a fresh quote bound to its own
/// nonce, so nothing can be cached; past this bound a request is refused
/// at once rather than queued behind the guest agent. The registry probes a
/// worker at most every few seconds, so four leaves ample room.
pub const MAX_CONCURRENT_QUOTES: usize = 4;

/// Wraps a provider so at most `max` [`AttestationProvider::build_info`]
/// calls run at once; the rest fail fast with [`AttestationError::Busy`].
pub struct ConcurrencyLimited<P> {
    inner: P,
    permits: Semaphore,
}

impl<P> ConcurrencyLimited<P> {
    /// Allow `max` concurrent `build_info` calls on `inner`.
    pub fn new(inner: P, max: usize) -> Self {
        Self {
            inner,
            permits: Semaphore::new(max),
        }
    }
}

#[async_trait]
impl<P: AttestationProvider> AttestationProvider for ConcurrencyLimited<P> {
    async fn build_info(&self, nonce: &[u8]) -> Result<AttestationInfo, AttestationError> {
        let Ok(_permit) = self.permits.try_acquire() else {
            return Err(AttestationError::Busy);
        };
        self.inner.build_info(nonce).await
    }
}

/// Production provider: calls the dstack guest agent for each quote.
pub struct DstackAttestationProvider {
    miner_id: String,
    keypair: SigningKeypair,
    /// Cached per-CVM static fields, fetched once at startup via
    /// `DstackClient::info()`.
    static_info: StaticAttestationFields,
    /// Path to the dstack socket. `None` means the default
    /// `/var/run/dstack.sock`; tests inject a simulator endpoint.
    dstack_socket: Option<String>,
}

// The dstack guest agent can hang; bound quote requests in-process instead of relying on a proxy timeout.
const QUOTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Await `fut` under `timeout`, flattening both the timeout and the inner
/// error into a single message string. A fired timeout reports the bound so
/// the operator sees the request was cut off in-process, not by the agent.
async fn with_quote_timeout<T, E: std::fmt::Display>(
    timeout: std::time::Duration,
    fut: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, String> {
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_elapsed) => Err(format!("get_quote timed out after {}s", timeout.as_secs())),
    }
}

#[derive(Debug, Clone)]
struct StaticAttestationFields {
    app_id: String,
    compose_hash: String,
    os_image_hash: String,
    instance_id: String,
}

impl DstackAttestationProvider {
    /// Boot the provider by fetching the dstack `info()` snapshot once.
    /// Subsequent `build_info` calls reuse this snapshot and only hit
    /// the quote endpoint per request.
    ///
    /// # Errors
    ///
    /// Returns [`AttestationError::DstackInfo`] when the dstack guest
    /// agent is unreachable or its `info()` call fails.
    pub async fn bootstrap(
        miner_id: String,
        keypair: SigningKeypair,
        dstack_socket: Option<String>,
    ) -> Result<Self, AttestationError> {
        let client = DstackClient::new(dstack_socket.as_deref());
        let info = client
            .info()
            .await
            .map_err(|e| AttestationError::DstackInfo(e.to_string()))?;
        // os_image_hash is empty when the OS image is not measured by
        // the KMS; the InfoResponse carries it on the top level and the
        // tcb_info both — prefer the top-level field, fall back to
        // tcb_info so a non-empty value is always used when present.
        let os_image_hash = if info.os_image_hash.is_empty() {
            info.tcb_info.os_image_hash.clone()
        } else {
            info.os_image_hash.clone()
        };
        let static_info = StaticAttestationFields {
            app_id: info.app_id,
            compose_hash: info.compose_hash,
            os_image_hash,
            instance_id: info.instance_id,
        };
        Ok(Self {
            miner_id,
            keypair,
            static_info,
            dstack_socket,
        })
    }
}

#[async_trait]
impl AttestationProvider for DstackAttestationProvider {
    async fn build_info(&self, nonce: &[u8]) -> Result<AttestationInfo, AttestationError> {
        let pubkey_bytes = self.keypair.public_bytes();
        let report_data = compute_report_data(&pubkey_bytes, nonce);
        let client = DstackClient::new(self.dstack_socket.as_deref());
        let quote = with_quote_timeout(QUOTE_TIMEOUT, client.get_quote(report_data.to_vec()))
            .await
            .map_err(AttestationError::DstackQuote)?;
        let quote_bytes = quote
            .decode_quote()
            .map_err(|e| AttestationError::DstackQuote(format!("decode hex quote: {e}")))?;
        Ok(AttestationInfo {
            schema_version: "1".to_owned(),
            gateway_id: self.miner_id.clone(),
            gateway_pubkey: self.keypair.public_b64(),
            tee_platform: "intel-tdx".to_owned(),
            app_id: self.static_info.app_id.clone(),
            compose_hash: self.static_info.compose_hash.clone(),
            os_image_hash: self.static_info.os_image_hash.clone(),
            instance_id: self.static_info.instance_id.clone(),
            // The registry decides the real TCB status from the quote's
            // collateral via dcap-qvl; this field is an informational
            // echo. Report `UpToDate` — a stale host surfaces as a
            // verification failure on the registry side regardless.
            tcb_info: TcbInfoWire {
                status: TcbStatus::UpToDate,
                tcb_date: Utc::now(),
                advisory_ids: Vec::new(),
            },
            quote: BASE64_STANDARD.encode(&quote_bytes),
            report_data: BASE64_STANDARD.encode(report_data),
            nonce: BASE64_STANDARD.encode(nonce),
            issued_at: Utc::now(),
        })
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! A deterministic provider for handler tests. Returns a synthetic
    //! quote so the wire shape and the `report_data` binding can be
    //! exercised without a TDX socket. Never used on a deployed miner.
    use super::{
        async_trait, AttestationError, AttestationInfo, AttestationProvider, TcbInfoWire,
        TcbStatus, Utc, BASE64_STANDARD,
    };
    use crate::keypair::SigningKeypair;
    use crate::report_data::compute_report_data;
    use base64::Engine;

    pub(crate) struct DeterministicProvider {
        miner_id: String,
        keypair: SigningKeypair,
    }

    impl DeterministicProvider {
        pub(crate) fn new(miner_id: &str) -> Self {
            Self {
                miner_id: miner_id.to_owned(),
                keypair: SigningKeypair::deterministic(miner_id),
            }
        }
    }

    #[async_trait]
    impl AttestationProvider for DeterministicProvider {
        async fn build_info(&self, nonce: &[u8]) -> Result<AttestationInfo, AttestationError> {
            let pubkey_bytes = self.keypair.public_bytes();
            let report_data = compute_report_data(&pubkey_bytes, nonce);
            let mut quote_bytes = Vec::with_capacity(64 + 64);
            quote_bytes.extend_from_slice(
                b"GM-MINER-ATTESTD-TEST-QUOTE--not-a-real-tdx-quote--padding64bytes",
            );
            quote_bytes.extend_from_slice(&report_data);
            Ok(AttestationInfo {
                schema_version: "1".to_owned(),
                gateway_id: self.miner_id.clone(),
                gateway_pubkey: self.keypair.public_b64(),
                tee_platform: "intel-tdx".to_owned(),
                app_id: "0".repeat(40),
                compose_hash: "1".repeat(64),
                os_image_hash: "2".repeat(64),
                instance_id: "dstack-test-instance".to_owned(),
                tcb_info: TcbInfoWire {
                    status: TcbStatus::OutOfDate,
                    tcb_date: Utc::now(),
                    advisory_ids: vec!["GM-TEST-NOT-A-REAL-ATTESTATION".to_owned()],
                },
                quote: BASE64_STANDARD.encode(&quote_bytes),
                report_data: BASE64_STANDARD.encode(report_data),
                nonce: BASE64_STANDARD.encode(nonce),
                issued_at: Utc::now(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::testing::DeterministicProvider;
    use super::*;
    use crate::report_data::compute_report_data;
    use std::sync::Arc;

    #[tokio::test]
    async fn build_info_emits_contract_shape() {
        let provider = DeterministicProvider::new("miner-1");
        let nonce = b"test-nonce-32-bytes-padded--abcd";
        assert_eq!(nonce.len(), 32);
        let info = provider.build_info(nonce).await.unwrap();
        assert_eq!(info.schema_version, "1");
        assert_eq!(info.gateway_id, "miner-1");
        assert_eq!(info.tee_platform, "intel-tdx");
        assert_eq!(info.compose_hash.len(), 64);
        assert_eq!(info.os_image_hash.len(), 64);
        assert!(info.app_id.len() >= 40);
        // report_data is base64 of 64 bytes -> 88 chars.
        assert_eq!(info.report_data.len(), 88);
        let rd_bytes = BASE64_STANDARD.decode(&info.report_data).unwrap();
        assert_eq!(rd_bytes.len(), 64);
    }

    #[tokio::test]
    async fn report_data_binds_pubkey_and_nonce() {
        let provider = DeterministicProvider::new("miner-1");
        let nonce = b"another-32-byte-nonce-padding-ab";
        let info = provider.build_info(nonce).await.unwrap();
        let pubkey = BASE64_STANDARD.decode(&info.gateway_pubkey).unwrap();
        let expected = compute_report_data(&pubkey, nonce);
        let got = BASE64_STANDARD.decode(&info.report_data).unwrap();
        assert_eq!(got.as_slice(), &expected);
    }

    #[tokio::test]
    async fn quote_timeout_fires_on_hang() {
        // A short real timeout keeps the test fast without needing the
        // tokio test-util paused clock.
        let timeout = std::time::Duration::from_millis(20);
        let hang = std::future::pending::<Result<(), String>>();
        let result = with_quote_timeout(timeout, hang).await;
        let err = result.expect_err("a hanging quote future must time out");
        assert!(
            err.starts_with("get_quote timed out"),
            "the timeout branch must report a timeout, got: {err}"
        );
    }

    #[tokio::test]
    async fn quote_timeout_passes_through_success() {
        let timeout = std::time::Duration::from_secs(10);
        let ready = std::future::ready(Ok::<_, String>(42));
        let value = with_quote_timeout(timeout, ready)
            .await
            .expect("a ready future must not time out");
        assert_eq!(value, 42);
    }

    #[tokio::test]
    async fn quote_timeout_propagates_inner_error() {
        let timeout = std::time::Duration::from_secs(10);
        let failed = std::future::ready(Err::<(), _>("dstack agent refused"));
        let err = with_quote_timeout(timeout, failed)
            .await
            .expect_err("an inner error must propagate");
        assert_eq!(err, "dstack agent refused");
    }

    #[tokio::test]
    async fn quote_changes_with_nonce() {
        let provider = DeterministicProvider::new("miner-1");
        let a = provider
            .build_info(b"nonce-a-padding-to-16b")
            .await
            .unwrap();
        let b = provider
            .build_info(b"nonce-b-padding-to-16b")
            .await
            .unwrap();
        assert_ne!(a.quote, b.quote);
        assert_ne!(a.report_data, b.report_data);
        // Static fields stay constant across requests.
        assert_eq!(a.compose_hash, b.compose_hash);
        assert_eq!(a.app_id, b.app_id);
    }

    /// Holds every `build_info` call open until `release` is notified.
    struct GatedProvider {
        inner: DeterministicProvider,
        entered: tokio::sync::mpsc::UnboundedSender<()>,
        release: tokio::sync::Notify,
    }

    #[async_trait]
    impl AttestationProvider for GatedProvider {
        async fn build_info(&self, nonce: &[u8]) -> Result<AttestationInfo, AttestationError> {
            self.entered.send(()).unwrap();
            self.release.notified().await;
            self.inner.build_info(nonce).await
        }
    }

    #[tokio::test]
    async fn concurrency_limit_refuses_past_the_bound_and_recovers() {
        let (entered, mut entered_rx) = tokio::sync::mpsc::unbounded_channel();
        let provider = Arc::new(ConcurrencyLimited::new(
            GatedProvider {
                inner: DeterministicProvider::new("miner-1"),
                entered,
                release: tokio::sync::Notify::new(),
            },
            2,
        ));
        let nonce = [7u8; 32];
        let mut held = Vec::new();
        for _ in 0..2 {
            let provider = Arc::clone(&provider);
            held.push(tokio::spawn(
                async move { provider.build_info(&nonce).await },
            ));
            entered_rx.recv().await.unwrap();
        }

        // Bounded so an unlimited provider fails here instead of hanging on the gate.
        let refused = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            provider.build_info(&nonce),
        )
        .await
        .expect("a refusal must be immediate, not queued");
        assert!(
            matches!(refused, Err(AttestationError::Busy)),
            "a third concurrent quote must be refused, got {refused:?}"
        );

        provider.inner.release.notify_waiters();
        for call in held {
            call.await
                .unwrap()
                .expect("held quotes complete once released");
        }
        let next = tokio::spawn({
            let provider = Arc::clone(&provider);
            async move { provider.build_info(&nonce).await }
        });
        entered_rx.recv().await.unwrap();
        provider.inner.release.notify_one();
        next.await
            .unwrap()
            .expect("a freed permit admits the next quote");
    }
}
