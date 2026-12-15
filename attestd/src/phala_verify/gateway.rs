//! The gateway leg: `GET /v1/aci/attestation?nonce=<ours>` on `api.redpill.ai`.
//!
//! The quote's `report_data` is `SHA-256(statement) ‖ 0^32`, where the
//! statement is
//! `{"keyset_digest":"<digest>","nonce":"<our nonce>","purpose":"aci.report_data.v1"}`
//! and the digest is `sha256:` over the JCS of the served workload keyset.
//! The quote therefore attests the keyset for our nonce; the receipt key is
//! taken from it, its dstack-KMS custody chain must lead to the KMS the CVM
//! measured, and the TLS key the keyset names for the host must be the
//! connection's.

use dcap_qvl::QuoteCollateralV3;
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::phala_verify::cvm::{self, hex_array};
use crate::phala_verify::error::PhalaError;
use crate::phala_verify::event_log::{JsonEvent, MeasuredLog};
use crate::phala_verify::kms::{self, CustodyKey};
use crate::phala_verify::{jcs, GATEWAY_COMPOSE_HASHES, GATEWAY_HOST};
use crate::strict_json::parse_unique_json;

const DOCUMENT: &str = "gateway report";
const PURPOSE: &str = "aci.report_data.v1";
const RECEIPT_ROLE: &str = "receipt";
const ED25519: &str = "ed25519";
const KMS_PROVIDER: &str = "dstack-kms";

/// What the gateway leg verifies: the report bytes, the nonce we sent, the
/// SHA-256 of the connection's TLS `SubjectPublicKeyInfo`, the Intel
/// collateral for the report's quote, and the time.
pub struct GatewayEvidence<'a> {
    pub report: &'a [u8],
    pub nonce: &'a [u8; 32],
    pub live_spki_sha256: &'a [u8; 32],
    pub collateral: QuoteCollateralV3,
    pub now: u64,
}

/// A gateway whose keyset is attested for our nonce.
#[derive(Clone, Debug)]
pub struct VerifiedGateway {
    pub(super) keyset_digest: String,
    pub(super) receipt_key_id: String,
    pub(super) receipt_key: VerifyingKey,
    pub(super) expires_at: u64,
}

impl VerifiedGateway {
    /// `sha256:<hex>` of the attested keyset; every response's
    /// `x-aci-keyset-digest` must equal it.
    #[must_use]
    pub fn keyset_digest(&self) -> &str {
        &self.keyset_digest
    }

    /// When the keyset or the collateral that appraised it expires.
    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

#[derive(Deserialize)]
struct Report {
    workload_keyset_digest: String,
    attestation: Attestation,
}

#[derive(Deserialize)]
struct Attestation {
    workload_keyset: Value,
    report_data: String,
    evidence: Evidence,
}

#[derive(Deserialize)]
struct Evidence {
    quote: String,
    quote_report_data: String,
    event_log: String,
    app_compose: String,
    key_custody: KeyCustody,
    downstream_tls_binding: TlsKey,
}

#[derive(Deserialize)]
struct KeyCustody {
    provider: String,
    keys: Vec<CustodyKey>,
}

#[derive(Deserialize)]
struct Keyset {
    not_after: u64,
    receipt_signing_keys: Vec<KeyedKey>,
    tls_public_keys: Vec<TlsKey>,
}

#[derive(Deserialize)]
struct KeyedKey {
    key_id: String,
    algo: String,
    public_key: String,
}

#[derive(Deserialize)]
struct TlsKey {
    domain: String,
    spki_sha256: String,
}

/// Verify a gateway attestation report.
///
/// # Errors
///
/// Returns the first failing check as a [`PhalaError`].
pub fn verify_gateway(evidence: GatewayEvidence<'_>) -> Result<VerifiedGateway, PhalaError> {
    let GatewayEvidence {
        report,
        nonce,
        live_spki_sha256,
        collateral,
        now,
    } = evidence;
    let report: Report = parse(report)?;
    let attestation = &report.attestation;
    let keyset_digest = jcs::digest(&attestation.workload_keyset)
        .map_err(|detail| PhalaError::malformed(DOCUMENT, detail))?;
    if keyset_digest != report.workload_keyset_digest {
        return Err(PhalaError::KeysetDigest);
    }
    let keyset: Keyset = serde_json::from_value(attestation.workload_keyset.clone())
        .map_err(|error| PhalaError::malformed(DOCUMENT, error))?;
    let quote = cvm::verify_quote(&attestation.evidence.quote, collateral, now)?;
    check_report_data(attestation, &keyset_digest, nonce, &quote.td.report_data)?;
    let log = measured_log(&attestation.evidence.event_log)?;
    let reference = cvm::check_measurements(&quote.td, &log)?;
    if reference.gpu_count != 0 {
        return Err(PhalaError::Measurement(format!(
            "{} is not a gateway class",
            reference.name
        )));
    }
    cvm::check_compose(
        &log,
        &attestation.evidence.app_compose,
        &GATEWAY_COMPOSE_HASHES,
    )?;
    let (receipt_key_id, receipt_key) = check_custody(&attestation.evidence, &keyset, &log)?;
    check_tls(
        &attestation.evidence.downstream_tls_binding,
        &keyset,
        live_spki_sha256,
    )?;
    if keyset.not_after <= now {
        return Err(PhalaError::KeysetExpired);
    }
    Ok(VerifiedGateway {
        keyset_digest,
        receipt_key_id,
        receipt_key,
        expires_at: keyset.not_after.min(quote.collateral_expires),
    })
}

fn parse(bytes: &[u8]) -> Result<Report, PhalaError> {
    let value = parse_unique_json(bytes).map_err(|error| PhalaError::malformed(DOCUMENT, error))?;
    serde_json::from_value(value).map_err(|error| PhalaError::malformed(DOCUMENT, error))
}

fn measured_log(event_log: &str) -> Result<MeasuredLog, PhalaError> {
    let value = parse_unique_json(event_log.as_bytes())
        .map_err(|error| PhalaError::malformed(DOCUMENT, error))?;
    let entries: Vec<JsonEvent> =
        serde_json::from_value(value).map_err(|error| PhalaError::malformed(DOCUMENT, error))?;
    MeasuredLog::new(&entries)
}

fn check_report_data(
    attestation: &Attestation,
    keyset_digest: &str,
    nonce: &[u8; 32],
    quoted: &[u8; 64],
) -> Result<(), PhalaError> {
    let statement = format!(
        r#"{{"keyset_digest":"{keyset_digest}","nonce":"{}","purpose":"{PURPOSE}"}}"#,
        hex::encode(nonce)
    );
    let mut expected = [0_u8; 64];
    expected[..32].copy_from_slice(&Sha256::digest(statement.as_bytes()));
    let served: [u8; 32] = hex_array(DOCUMENT, "report_data", &attestation.report_data)?;
    if served[..] != expected[..32] {
        return Err(PhalaError::ReportData("attestation.report_data"));
    }
    let quote_report_data: [u8; 64] = hex_array(
        DOCUMENT,
        "quote_report_data",
        &attestation.evidence.quote_report_data,
    )?;
    if quote_report_data != expected {
        return Err(PhalaError::ReportData("evidence.quote_report_data"));
    }
    if *quoted != expected {
        return Err(PhalaError::ReportData("quote"));
    }
    Ok(())
}

fn check_custody(
    evidence: &Evidence,
    keyset: &Keyset,
    log: &MeasuredLog,
) -> Result<(String, VerifyingKey), PhalaError> {
    let [receipt] = keyset.receipt_signing_keys.as_slice() else {
        return Err(PhalaError::Custody(
            "keyset must name exactly one receipt key",
        ));
    };
    if receipt.algo != ED25519 || evidence.key_custody.provider != KMS_PROVIDER {
        return Err(PhalaError::Custody(
            "receipt key is not a dstack-KMS ed25519 key",
        ));
    }
    let app_id: [u8; 20] = log
        .runtime_event("app-id")?
        .try_into()
        .map_err(|_| PhalaError::malformed(DOCUMENT, "app-id is not 20 bytes"))?;
    let root = kms::root_of_key_provider(log.runtime_event("key-provider")?)?;
    for key in &evidence.key_custody.keys {
        kms::verify_custody(key, &app_id, root)?;
    }
    let backed = evidence.key_custody.keys.iter().any(|key| {
        key.role == RECEIPT_ROLE && key.algo == ED25519 && key.public_key == receipt.public_key
    });
    if !backed {
        return Err(PhalaError::Custody("receipt key has no custody entry"));
    }
    let bytes: [u8; 32] = hex_array(DOCUMENT, "receipt public_key", &receipt.public_key)?;
    let key = VerifyingKey::from_bytes(&bytes)
        .map_err(|_| PhalaError::Custody("receipt key is not an ed25519 point"))?;
    Ok((receipt.key_id.clone(), key))
}

fn check_tls(binding: &TlsKey, keyset: &Keyset, live: &[u8; 32]) -> Result<(), PhalaError> {
    if binding.domain != GATEWAY_HOST {
        return Err(PhalaError::TlsSpki("downstream binding names another host"));
    }
    let bound: [u8; 32] = hex_array(DOCUMENT, "downstream spki_sha256", &binding.spki_sha256)?;
    if bound != *live {
        return Err(PhalaError::TlsSpki(
            "downstream binding is not the connection's key",
        ));
    }
    let mut listed = keyset
        .tls_public_keys
        .iter()
        .filter(|key| key.domain == GATEWAY_HOST);
    let (Some(key), None) = (listed.next(), listed.next()) else {
        return Err(PhalaError::TlsSpki("keyset must list one key for the host"));
    };
    let keyed: [u8; 32] = hex_array(DOCUMENT, "keyset spki_sha256", &key.spki_sha256)?;
    if keyed != *live {
        return Err(PhalaError::TlsSpki(
            "keyset key is not the connection's key",
        ));
    }
    Ok(())
}
