//! ARK-issued ASK intermediate revocation collateral for authenticated SNP chains.
//! This is not an ASK-issued VCEK revocation decision.

use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures_util::StreamExt as _;
use rustls::{ClientConfig, RootCertStore};
use x509_parser::extensions::ParsedExtension;
use x509_parser::oid_registry::{
    OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER, OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
};
use x509_parser::prelude::{FromDer as _, X509Certificate};

use super::snp_platform::Generation;

use crate::kubetee_verify::evidence_snp::VerifiedIntermediate;

const MAX_CRL_BYTES: usize = 1024 * 1024;
const CRL_FETCH_TIMEOUT: Duration = Duration::from_secs(15);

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
        let mut tls = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .use_preconfigured_tls(tls)
            .connect_timeout(CRL_FETCH_TIMEOUT)
            .timeout(CRL_FETCH_TIMEOUT)
            .build()
            .context("build TLS 1.3 AMD intermediate CRL client")?;
        Ok(Self { client })
    }
}

fn intermediate_url(generation: Generation) -> String {
    // Only the verified generation selects the fixed AMD KDS family path.
    // AIA/CDP text, env URLs, and caller redirects are never fetch inputs.
    format!("https://kdsintf.amd.com/vcek/v1/{generation}/crl")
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
            .with_context(|| format!("fetch required AMD intermediate CRL from {source}"))?
            .error_for_status()
            .with_context(|| format!("AMD intermediate CRL endpoint {source} returned an error"))?;
        ensure!(
            response.url().as_str() == source,
            "AMD intermediate CRL response changed its request URL"
        );
        if response
            .content_length()
            .is_some_and(|length| length > MAX_CRL_BYTES as u64)
        {
            bail!("AMD intermediate CRL exceeds {MAX_CRL_BYTES} bytes");
        }
        let mut stream = response.bytes_stream();
        let mut der = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("read AMD intermediate CRL body")?;
            ensure!(
                der.len() + chunk.len() <= MAX_CRL_BYTES,
                "AMD intermediate CRL exceeds {MAX_CRL_BYTES} bytes"
            );
            der.extend_from_slice(&chunk);
        }
        Ok(RetrievedCrl { der, source })
    }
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

pub(crate) async fn appraise_intermediate_crl(
    intermediate: &VerifiedIntermediate,
    fetcher: &dyn IntermediateCrlFetch,
    now: DateTime<Utc>,
) -> Result<VerifiedCrl> {
    let fetched = fetcher.fetch(intermediate.generation).await?;
    let valid = appraise_retrieved(
        &intermediate.ark_der,
        &intermediate.ask_der,
        intermediate.generation,
        fetched,
        now,
    )?;
    ensure!(
        valid.next_update > Utc::now(),
        "intermediate CRL next_update is no longer current after appraisal"
    );
    Ok(valid)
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
            root["evidence"]["quote_report_data"].as_str(),
            now(),
        )
        .unwrap();
        assert!(
            appraise_intermediate_crl(&measurements.intermediate, &Offline, now())
                .await
                .is_err()
        );
        assert!(appraise(include_bytes!(
            "../../tests/fixtures/kubetee/snp/collateral/past-next-crl.der"
        ))
        .is_err());
    }
}
