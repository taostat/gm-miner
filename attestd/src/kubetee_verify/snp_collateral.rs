//! ARK-issued ASK intermediate revocation collateral for authenticated SNP chains.
//! This is not an ASK-issued VCEK revocation decision.

#![cfg_attr(
    test,
    expect(
        clippy::duration_suboptimal_units,
        reason = "retain pre-existing second-based durations outside this change"
    )
)]

use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use x509_parser::extensions::ParsedExtension;
use x509_parser::oid_registry::{
    OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER, OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
};
use x509_parser::prelude::{FromDer as _, X509Certificate};

use super::snp_platform::Generation;

use crate::kubetee_verify::evidence_snp::VerifiedIntermediate;

const MAX_CRL_BYTES: usize = 1024 * 1024;
const CRL_FETCH_TIMEOUT: Duration = Duration::from_secs(15);
/// The only host the CRL client may connect to.
const AMD_KDS_HOST: &str = "kdsintf.amd.com";

#[derive(Clone, Debug)]
pub(crate) struct RetrievedCrl {
    der: Vec<u8>,
    source: String,
}

#[derive(Clone, Debug)]
pub(crate) struct VerifiedCrl {
    pub generation: String,
    pub der: Vec<u8>,
    pub source: String,
    pub last_update: DateTime<Utc>,
    pub next_update: DateTime<Utc>,
}

#[async_trait]
pub(crate) trait IntermediateCrlFetch: Send + Sync {
    async fn fetch(&self, generation: Generation) -> Result<RetrievedCrl>;
}

pub(crate) struct HttpsIntermediateCrlFetch {
    client: reqwest::Client,
}

impl HttpsIntermediateCrlFetch {
    pub(crate) fn new() -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // TLS 1.2 exception, for this client only. kdsintf.amd.com serves only
        // TLS 1.2 (a TLS 1.3-only ClientHello gets alert 70, protocol_version),
        // so a TLS 1.3-only client can never fetch the CRL and every SNP
        // appraisal would fail closed. The transport is not what the CRL's
        // trust rests on: `appraise_retrieved` accepts it only with the ARK's
        // signature, the ARK as issuer, the ARK's key id as AKI, and a current
        // this/next_update window. The relaxation is held to that one host:
        // `KdsOnlyVerifier` refuses every other server name, and the request
        // stays https-only, without redirects or proxies, under webpki roots.
        // The gateway and signed-document clients stay TLS 1.3 only.
        let tls = kds_tls_config(roots)?;
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .use_preconfigured_tls(tls)
            .connect_timeout(CRL_FETCH_TIMEOUT)
            .timeout(CRL_FETCH_TIMEOUT)
            .build()
            .context("build AMD KDS intermediate CRL client")?;
        Ok(Self { client })
    }
}

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// TLS 1.2 or 1.3, HTTP/1.1, and only `AMD_KDS_HOST` under `roots`.
fn kds_tls_config(roots: RootCertStore) -> Result<ClientConfig> {
    let verifier = KdsOnlyVerifier::new(roots)?;
    let mut tls = ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .context("select TLS 1.2 and 1.3 for the AMD KDS CRL client")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tls)
}

/// Standard webpki server verification, restricted to `AMD_KDS_HOST`.
///
/// The CRL client accepts TLS 1.2, so it must not be usable for any other
/// host: a certificate that is valid for its own name is still refused
/// unless that name is the AMD KDS.
#[derive(Debug)]
struct KdsOnlyVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl KdsOnlyVerifier {
    fn new(roots: RootCertStore) -> Result<Self> {
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), ring_provider())
            .build()
            .context("build AMD KDS certificate verifier")?;
        Ok(Self { inner })
    }
}

impl ServerCertVerifier for KdsOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let is_kds =
            matches!(server_name, ServerName::DnsName(name) if name.as_ref() == AMD_KDS_HOST);
        if !is_kds {
            return Err(rustls::Error::General(format!(
                "the TLS 1.2 CRL client connects only to {AMD_KDS_HOST}, not {}",
                server_name.to_str()
            )));
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn intermediate_url(generation: Generation) -> String {
    // Only the verified generation selects the fixed AMD KDS family path.
    // AIA/CDP text, env URLs, and caller redirects are never fetch inputs.
    format!("https://{AMD_KDS_HOST}/vcek/v1/{generation}/crl")
}

#[async_trait]
impl IntermediateCrlFetch for HttpsIntermediateCrlFetch {
    async fn fetch(&self, generation: Generation) -> Result<RetrievedCrl> {
        let source = intermediate_url(generation);
        let response = self
            .client
            .get(&source)
            .send()
            .await
            .with_context(|| format!("fetch required AMD intermediate CRL from {source}"))?;
        read_crl(response, source).await
    }
}

async fn read_crl(response: reqwest::Response, source: String) -> Result<RetrievedCrl> {
    ensure!(
        response.url().as_str() == source,
        "AMD intermediate CRL response changed its request URL"
    );
    let der = super::read_collateral(response, "AMD intermediate CRL", MAX_CRL_BYTES).await?;
    Ok(RetrievedCrl { der, source })
}

fn chrono_time(value: x509_parser::time::ASN1Time) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp(value.timestamp(), 0)
        .context("CRL timestamp is outside chrono's range")
}

fn appraise_retrieved(
    ark_der: &[u8],
    ask_der: &[u8],
    generation: Generation,
    collateral: RetrievedCrl,
    now: DateTime<Utc>,
) -> Result<VerifiedCrl> {
    ensure!(
        collateral.source == intermediate_url(generation),
        "intermediate CRL processor/source does not match the authenticated generation"
    );
    ensure!(
        !collateral.der.is_empty() && collateral.der.len() <= MAX_CRL_BYTES,
        "intermediate CRL is empty or exceeds its bound"
    );
    let (ark_rem, ark) =
        X509Certificate::from_der(ark_der).context("parse verified SNP ARK DER")?;
    let (ask_rem, ask) =
        X509Certificate::from_der(ask_der).context("parse verified SNP ASK DER")?;
    ensure!(
        ark_rem.is_empty() && ask_rem.is_empty(),
        "verified AMD chain has trailing DER"
    );
    let (remainder, crl) =
        x509_parser::parse_x509_crl(&collateral.der).context("parse AMD intermediate CRL DER")?;
    ensure!(remainder.is_empty(), "intermediate CRL has trailing DER");
    ensure!(
        crl.version().map(|version| version.0) == Some(1),
        "intermediate CRL is not X.509 v2"
    );
    ensure!(
        crl.tbs_cert_list.signature.algorithm == crl.signature_algorithm.algorithm,
        "intermediate CRL inner/outer signature algorithms differ"
    );
    crl.tbs_cert_list
        .extensions_map()
        .context("intermediate CRL has duplicate extensions")?;
    ensure!(
        crl.issuer() == ark.subject(),
        "intermediate CRL issuer is not the verified ARK"
    );
    let ark_ski = ark
        .iter_extensions()
        .find_map(|extension| match extension.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(identifier) => Some(identifier.0),
            _ => None,
        })
        .context("verified ARK has no subject key identifier")?;
    let aki = crl
        .extensions()
        .iter()
        .find(|extension| extension.oid == OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
        .and_then(|extension| match extension.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(identifier) => Some(identifier),
            _ => None,
        })
        .context("intermediate CRL has no authority key identifier")?;
    ensure!(
        aki.key_identifier.as_ref().map(|identifier| identifier.0) == Some(ark_ski),
        "intermediate CRL authority key ID is not the ARK's"
    );
    ensure!(
        ark.iter_extensions()
            .any(|extension| extension.oid == OID_X509_EXT_SUBJECT_KEY_IDENTIFIER),
        "ARK subject key identifier was not parsed"
    );
    let key_usage = ark.key_usage().context("parse ARK key usage")?;
    ensure!(
        key_usage.is_some_and(|usage| usage.value.crl_sign()),
        "ARK cannot sign CRLs"
    );
    crl.verify_signature(ark.public_key())
        .context("intermediate CRL signature does not verify under the verified ARK")?;
    let (last_update, next_update) = crl_update_window(&crl, now)?;
    ensure!(
        !crl.iter_revoked_certificates()
            .any(|entry| entry.serial() == &ask.tbs_certificate.serial),
        "the verified ASK serial is revoked in the ARK-issued intermediate CRL"
    );
    Ok(VerifiedCrl {
        generation: generation.to_string(),
        der: collateral.der,
        source: collateral.source,
        last_update,
        next_update,
    })
}

fn crl_update_window(
    crl: &x509_parser::revocation_list::CertificateRevocationList<'_>,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let last_update = chrono_time(crl.last_update())?;
    let next_update = chrono_time(
        crl.next_update()
            .context("intermediate CRL has no next_update")?,
    )?;
    ensure!(
        last_update <= now,
        "intermediate CRL last_update is in the future"
    );
    ensure!(
        last_update < next_update,
        "intermediate CRL validity interval is empty"
    );
    ensure!(
        now < next_update,
        "intermediate CRL is expired at next_update"
    );
    Ok((last_update, next_update))
}

pub(crate) async fn appraise_intermediate_crl(
    intermediate: &VerifiedIntermediate,
    fetcher: &dyn IntermediateCrlFetch,
    clock: &crate::attested_pool::Clock,
    slot: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Result<(VerifiedCrl, DateTime<Utc>)> {
    let fetched = fetcher.fetch(intermediate.generation).await?;
    let intermediate = intermediate.clone();
    let clock = Arc::clone(clock);
    crate::upstream_proxy::blocking(move || {
        // Count queued and running CRL work against the same appraisal cap
        // as evidence verification, even if the request is cancelled.
        let _slot = slot;
        let verified_at = clock();
        let valid = appraise_retrieved(
            &intermediate.ark_der,
            &intermediate.ask_der,
            intermediate.generation,
            fetched,
            verified_at,
        )?;
        Ok((valid, verified_at))
    })
    .await
}

/// Appraise a CRL a receipt recorded, with no fetch, at the receipt's time.
pub(crate) fn appraise_recorded(
    intermediate: &VerifiedIntermediate,
    der: &[u8],
    source: &str,
    now: DateTime<Utc>,
) -> Result<VerifiedCrl> {
    appraise_retrieved(
        &intermediate.ark_der,
        &intermediate.ask_der,
        intermediate.generation,
        RetrievedCrl {
            der: der.to_vec(),
            source: source.to_owned(),
        },
        now,
    )
}

/// The genuine AMD KDS answer for `generation`, replayed from `der`.
#[cfg(test)]
pub(crate) fn retrieved_for_test(generation: Generation, der: &[u8]) -> RetrievedCrl {
    RetrievedCrl {
        der: der.to_vec(),
        source: intermediate_url(generation),
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "fixed synthetic public DER test fixtures"
    )]

    use anyhow::Result;
    use chrono::{DateTime, TimeZone, Utc};
    use serde_json::Value;

    use super::*;

    const ARK: &[u8] = include_bytes!("../../tests/fixtures/kubetee/snp/collateral/ark.der");
    const ASK: &[u8] = include_bytes!("../../tests/fixtures/kubetee/snp/collateral/ask.der");
    const VALID: &[u8] =
        include_bytes!("../../tests/fixtures/kubetee/snp/collateral/valid-crl.der");
    const LIVE: &str = include_str!("../../tests/fixtures/kubetee/snp/v2-snp-live.json");

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 2, 0, 0, 0).unwrap()
    }

    const TEST_CA: &[u8] = include_bytes!("../../tests/fixtures/kubetee/test_ca.der");
    /// CN/SAN llm.kubetee.ai, issued by `TEST_CA`.
    const TEST_LEAF: &[u8] = include_bytes!("../../tests/fixtures/kubetee/test_leaf.der");
    const TEST_KEY: &[u8] = include_bytes!("../../tests/fixtures/kubetee/test_leaf_key.pk8");

    fn test_roots() -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(TEST_CA)).unwrap();
        roots
    }

    #[tokio::test]
    async fn crl_requires_a_complete_200_even_with_valid_der() {
        use reqwest::ResponseBuilderExt as _;
        let source = intermediate_url(Generation::Genoa);
        let response = |status| {
            axum::http::Response::builder()
                .status(status)
                .url(source.parse().unwrap())
                .body(VALID)
                .unwrap()
                .into()
        };
        let control = read_crl(response(200), source.clone()).await.unwrap();
        appraise_retrieved(ARK, ASK, Generation::Genoa, control, now()).unwrap();
        for status in [302, 307, 206, 500] {
            let error = read_crl(response(status), source.clone())
                .await
                .unwrap_err();
            assert!(
                format!("{error:#}").contains(&status.to_string()),
                "{error:#}"
            );
        }
    }

    #[test]
    fn every_crl_url_is_https_on_the_amd_kds() {
        for generation in [Generation::Milan, Generation::Genoa, Generation::Turin] {
            let url = reqwest::Url::parse(&intermediate_url(generation)).unwrap();
            assert_eq!(url.scheme(), "https");
            assert_eq!(url.host_str(), Some(AMD_KDS_HOST));
            assert_eq!(url.port(), None);
        }
    }

    #[test]
    fn the_tls_1_2_crl_verifier_refuses_every_host_but_the_amd_kds() {
        let leaf = CertificateDer::from(TEST_LEAF);
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000));
        let guarded = KdsOnlyVerifier::new(test_roots()).unwrap();
        let llm = ServerName::try_from("llm.kubetee.ai").unwrap();
        // Control: plain webpki accepts this leaf for its own name, so a
        // refusal below comes from the host guard, not from the chain.
        assert!(guarded
            .inner
            .verify_server_cert(&leaf, &[], &llm, &[], now)
            .is_ok());
        for name in [
            "llm.kubetee.ai",
            "kdsintf.amd.com.example",
            "kds.amd.com",
            "KDSINTF.AMD.COM.",
            "127.0.0.1",
        ] {
            let server_name = ServerName::try_from(name).unwrap();
            let error = guarded
                .verify_server_cert(&leaf, &[], &server_name, &[], now)
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("connects only to kdsintf.amd.com"),
                "{name}: {error}"
            );
        }
        // The guard narrows webpki, it does not replace it: the KDS name
        // still needs a certificate valid for it.
        let kds = ServerName::try_from(AMD_KDS_HOST).unwrap();
        let error = guarded
            .verify_server_cert(&leaf, &[], &kds, &[], now)
            .unwrap_err();
        assert!(!error.to_string().contains("connects only to"), "{error}");
    }

    #[tokio::test]
    async fn the_tls_1_2_crl_client_cannot_reach_another_tls_1_2_host() {
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        let server = rustls::ServerConfig::builder_with_provider(ring_provider())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(TEST_LEAF.to_vec())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(TEST_KEY.to_vec().into()),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let accept = tokio::spawn(async move { acceptor.accept(server_io).await.is_ok() });
        let connector = TlsConnector::from(Arc::new(kds_tls_config(test_roots()).unwrap()));
        let error = connector
            .connect(ServerName::try_from("llm.kubetee.ai").unwrap(), client_io)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("connects only to kdsintf.amd.com"),
            "{error}"
        );
        assert!(!accept.await.unwrap());
    }

    fn retrieved(der: &[u8]) -> RetrievedCrl {
        RetrievedCrl {
            der: der.to_vec(),
            source: intermediate_url(Generation::Genoa),
        }
    }

    fn appraise(der: &[u8]) -> Result<VerifiedCrl> {
        appraise_retrieved(ARK, ASK, Generation::Genoa, retrieved(der), now())
    }

    #[test]
    fn the_signed_crl_control_is_not_revoked_and_keeps_exact_replay_bytes() {
        // SYNTHETIC TEST CHAIN ONLY: the DER is signed by its generated ARK,
        // not AMD. This tests exact issuer/AKI/signature appraisal, not a
        // re-signing of AMD's production ARK or the genuine hardware report.
        let valid = appraise(VALID).unwrap();
        assert_eq!(valid.generation, "Genoa");
        assert_eq!(valid.der, VALID);
        assert_eq!(valid.source, "https://kdsintf.amd.com/vcek/v1/Genoa/crl");
        assert_eq!(
            valid.last_update,
            Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap()
        );
        assert_eq!(
            valid.next_update,
            Utc.with_ymd_and_hms(2026, 12, 4, 0, 0, 0).unwrap()
        );
    }

    #[test]
    fn malformed_signature_issuer_keyid_time_revocation_and_processor_all_fail() {
        let healthy = appraise(VALID);
        assert!(healthy.is_ok());
        for fixture in [
            "truncated-crl.der",
            "bad-signature-crl.der",
            "wrong-issuer-crl.der",
            "wrong-keyid-crl.der",
            "future-last-crl.der",
            "past-next-crl.der",
            "equal-next-crl.der",
            "revoked-crl.der",
        ] {
            let bytes: &[u8] = match fixture {
                "truncated-crl.der" => {
                    include_bytes!("../../tests/fixtures/kubetee/snp/collateral/truncated-crl.der")
                }
                "bad-signature-crl.der" => include_bytes!(
                    "../../tests/fixtures/kubetee/snp/collateral/bad-signature-crl.der"
                ),
                "wrong-issuer-crl.der" => include_bytes!(
                    "../../tests/fixtures/kubetee/snp/collateral/wrong-issuer-crl.der"
                ),
                "wrong-keyid-crl.der" => include_bytes!(
                    "../../tests/fixtures/kubetee/snp/collateral/wrong-keyid-crl.der"
                ),
                "future-last-crl.der" => include_bytes!(
                    "../../tests/fixtures/kubetee/snp/collateral/future-last-crl.der"
                ),
                "past-next-crl.der" => {
                    include_bytes!("../../tests/fixtures/kubetee/snp/collateral/past-next-crl.der")
                }
                "equal-next-crl.der" => {
                    include_bytes!("../../tests/fixtures/kubetee/snp/collateral/equal-next-crl.der")
                }
                _ => include_bytes!("../../tests/fixtures/kubetee/snp/collateral/revoked-crl.der"),
            };
            assert!(appraise(bytes).is_err(), "{fixture} passed");
        }
        assert!(appraise(&[]).is_err());
        let mut trailing = VALID.to_vec();
        trailing.push(0);
        assert!(appraise(&trailing).is_err());
        let wrong_processor = RetrievedCrl {
            der: VALID.to_vec(),
            source: intermediate_url(Generation::Milan),
        };
        assert!(appraise_retrieved(ARK, ASK, Generation::Genoa, wrong_processor, now()).is_err());
    }

    struct Offline;
    #[async_trait::async_trait]
    impl IntermediateCrlFetch for Offline {
        async fn fetch(&self, _generation: Generation) -> Result<RetrievedCrl> {
            anyhow::bail!("synthetic CRL network outage")
        }
    }

    #[tokio::test]
    async fn genuine_hardware_cannot_admit_when_its_required_crl_is_offline() {
        let root: Value = serde_json::from_str(LIVE).unwrap();
        let measurements = crate::kubetee_verify::evidence_snp::verify_snp(
            &crate::kubetee_verify::evidence_snp::parse_snp(&root["evidence"]["snp"]).unwrap(),
            root["evidence"]["quote_report_data"].as_str().unwrap(),
            now(),
        )
        .unwrap();
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        assert!(appraise_intermediate_crl(
            &measurements.intermediate,
            &Offline,
            &crate::attested_pool::system_clock(),
            Arc::new(slots.try_acquire_owned().unwrap()),
        )
        .await
        .is_err());
        assert!(appraise(include_bytes!(
            "../../tests/fixtures/kubetee/snp/collateral/past-next-crl.der"
        ))
        .is_err());
    }
}
