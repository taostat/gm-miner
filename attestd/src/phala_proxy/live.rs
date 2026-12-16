//! The live gateway: `api.redpill.ai` over `WebPKI` TLS, Intel PCS
//! collateral, NVIDIA NRAS and the app contracts' allow-lists.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use dcap_qvl::collateral::{CollateralClient, INTEL_PCS_URL};
use hyper::client::conn::http1::SendRequest;
use rustls::{ClientConfig, RootCertStore};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::info;

use crate::phala_proxy::link::{
    fetch_receipt, fetch_unauthenticated, Clock, Connection, Exchange, Grant as LinkGrant, Link,
    Upstream, SESSION_BUDGET,
};
use crate::phala_proxy::rpc::RpcAllowList;
use crate::phala_proxy::sessions::Sessions;
use crate::phala_proxy::{ProxyError, PROVIDER};
use crate::phala_verify::{
    off_runtime, verify_receipt, GatewayInputs, GatewayReport, PhalaError, ReceiptExpectation,
    Session, SessionInputs, VerifiedGateway, VerifiedReceipt, VerifiedSession, GATEWAY_HOST,
};
use crate::tee_evidence::nras::NrasClient;
use crate::tee_evidence::{self, random_nonce, spki_sha256};
use crate::upstream_proxy;

/// The bound on fetching the collateral for one quote.
const COLLATERAL_TIMEOUT: Duration = Duration::from_secs(10);

/// A gateway result and the connection key it was attested on.
pub struct Grant {
    gateway: VerifiedGateway,
    spki_sha256: [u8; 32],
}

impl LinkGrant for Grant {
    fn valid_until(&self) -> u64 {
        self.gateway.valid_until()
    }

    fn covers(&self, sent_at: u64) -> bool {
        self.gateway
            .check_request(&self.spki_sha256, sent_at)
            .is_ok()
    }

    fn renews(&self, previous: &Self) -> bool {
        self.spki_sha256 == previous.spki_sha256 && self.gateway.same_keyset(&previous.gateway)
    }

    fn spki_sha256(&self) -> [u8; 32] {
        self.spki_sha256
    }
}

pub struct LiveGateway {
    clock: Arc<dyn Clock>,
    tls: TlsConnector,
    collateral: CollateralClient,
    nras: NrasClient,
    allow_list: RpcAllowList,
    sessions: Sessions,
}

impl LiveGateway {
    /// Build the live gateway: `WebPKI` roots, HTTP/1.1, Intel PCS
    /// collateral and the public RPC endpoints of [`RpcAllowList::public`],
    /// reading the time from `clock`.
    ///
    /// # Errors
    ///
    /// Returns an error when a client cannot be built.
    pub fn new(clock: Arc<dyn Clock>) -> anyhow::Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            clock,
            tls: TlsConnector::from(Arc::new(config)),
            collateral: CollateralClient::with_default_http(INTEL_PCS_URL)?,
            nras: NrasClient::new()?,
            allow_list: RpcAllowList::public()?,
            sessions: Sessions::default(),
        })
    }

    async fn collateral(&self, quote: &[u8]) -> Result<dcap_qvl::QuoteCollateralV3, ProxyError> {
        timeout(
            COLLATERAL_TIMEOUT,
            tee_evidence::fetch_collateral(&self.collateral, quote),
        )
        .await
        .map_err(|_| ProxyError::unavailable("Intel collateral fetch timed out"))?
        .map_err(|error| ProxyError::unavailable(format_args!("{error:#}")))
    }

    /// Fetch and verify the session `receipt` names.
    async fn verify_session(
        &self,
        link: &mut Link<'_, Self>,
        receipt: &VerifiedReceipt,
        cached: Option<VerifiedSession>,
    ) -> Result<VerifiedSession, PhalaError> {
        let unavailable = |error: ProxyError| PhalaError::Unavailable(error.to_string());
        let path = format!("/v1/aci/sessions/{}", receipt.session_id());
        let record = link.get(&path, None).await.map_err(unavailable)?;
        let session = Session::parse(&record, receipt)?;
        let quote = hex::decode(session.quote_hex())
            .map_err(|_| PhalaError::Malformed("session quote is not hex".to_owned()))?;
        let request = session.nras_request()?;
        let nras = |error: anyhow::Error| PhalaError::Unavailable(format!("{error:#}"));
        let (collateral, jwks, response) = tokio::try_join!(
            async { self.collateral(&quote).await.map_err(unavailable) },
            async { self.nras.jwks().await.map_err(nras) },
            async { self.nras.attest_v4(request).await.map_err(nras) },
        )?;
        let now = self.clock.now().map_err(unavailable)?;
        let inputs = SessionInputs {
            receipt,
            collateral,
            nras_response: &response,
            jwks: &jwks,
            now,
            cached: cached.as_ref(),
        };
        let verified = session.verify(inputs, &self.allow_list).await?;
        info!(
            session = receipt.session_id(),
            reverified = cached.is_some(),
            "Redpill model session verified"
        );
        Ok(verified)
    }
}

#[async_trait]
impl Upstream for LiveGateway {
    type Grant = Grant;

    async fn connect(&self, attempt: usize) -> Result<Connection, ProxyError> {
        let connection = upstream_proxy::connect(&self.tls, PROVIDER, GATEWAY_HOST, None, attempt)
            .await
            .map_err(|error| ProxyError::unavailable(format_args!("{error:#}")))?;
        let spki_sha256 = spki_sha256(&connection.leaf).map_err(ProxyError::rejected)?;
        info!(peer = %connection.peer, "Redpill gateway connected");
        Ok(Connection {
            sender: connection.sender,
            driver: connection.driver,
            spki_sha256,
        })
    }

    async fn attest(
        &self,
        sender: &mut SendRequest<Body>,
        spki_sha256: [u8; 32],
    ) -> Result<Grant, ProxyError> {
        let nonce = random_nonce();
        let path = format!("/v1/aci/attestation?nonce={}", hex::encode(nonce));
        let report = fetch_unauthenticated(sender, &path)
            .await
            .map_err(|error| ProxyError::unavailable(format_args!("gateway report: {error}")))?;
        let report = GatewayReport::parse(&report)?;
        let quote = hex::decode(report.quote_hex())
            .map_err(|_| ProxyError::rejected("gateway quote is not hex"))?;
        let collateral = self.collateral(&quote).await?;
        let now = self.clock.now()?;
        let inputs = GatewayInputs {
            nonce: &nonce,
            connection_spki_sha256: spki_sha256,
            collateral,
            now,
        };
        let gateway = report.verify(inputs, &self.allow_list).await?;
        let grant = Grant {
            gateway,
            spki_sha256,
        };
        info!(
            spki_sha256 = hex::encode(spki_sha256),
            valid_for = grant.valid_until().saturating_sub(now),
            "Redpill gateway attested"
        );
        Ok(grant)
    }

    /// Verify the receipt and its session from evidence read whole over
    /// the link; a close after that does not change the verdict. Whether
    /// the attestation still covers it is the caller's check.
    async fn verify(
        &self,
        link: &mut Link<'_, Self>,
        exchange: &Exchange,
        response_sha256: [u8; 32],
    ) -> Result<(), ProxyError> {
        let gateway = link.grant().gateway.clone();
        let receipt = fetch_receipt(link, &exchange.receipt_id, &exchange.api_key).await?;
        let clock = link.clock();
        let expected = ReceiptExpectation {
            model: exchange.model,
            connection_spki_sha256: link.spki_sha256(),
            sent_at: exchange.sent_at,
            request_sha256: exchange.request_sha256,
            response_sha256,
            now: clock.now()?,
        };
        let receipt = off_runtime(move || verify_receipt(&receipt, &gateway, &expected)).await?;
        let cover = self.sessions.cover(
            &receipt,
            &self.allow_list,
            || {
                clock
                    .now()
                    .map_err(|error| PhalaError::Unavailable(error.to_string()))
            },
            |cached| self.verify_session(link, &receipt, cached),
        );
        timeout(SESSION_BUDGET, cover).await.map_err(|_| {
            ProxyError::unavailable(format_args!(
                "session not verified within {SESSION_BUDGET:?}"
            ))
        })??;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phala_verify::tests::{gateway_at, live_spki, GLM_SERVED_AT};

    async fn grant(at: u64, spki_sha256: [u8; 32]) -> Grant {
        Grant {
            gateway: gateway_at(at).await,
            spki_sha256,
        }
    }

    #[tokio::test]
    async fn a_live_grant_covers_its_connection_until_it_lapses_and_renews_its_keyset() {
        let first = grant(GLM_SERVED_AT, live_spki()).await;
        assert!(first.covers(GLM_SERVED_AT));
        assert!(!first.covers(first.valid_until()));
        let renewed = grant(GLM_SERVED_AT + 200, live_spki()).await;
        assert!(renewed.renews(&first));
        let elsewhere = grant(GLM_SERVED_AT + 200, [7; 32]).await;
        assert!(!elsewhere.renews(&first));
        assert!(!elsewhere.covers(GLM_SERVED_AT + 200));
    }
}
