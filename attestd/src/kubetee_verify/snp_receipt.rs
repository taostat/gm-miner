//! The receipt of one admitted SNP appraisal, and its offline verification.
//!
//! A receipt holds every public input admission consumed: the attestation
//! response exactly as served (the AMD-signed report, its certificate chain,
//! the `InitData`, the keyset, the binding statement and the `key_possession`
//! signature), the nonce sent, the connection's TLS leaf, the ARK-issued CRL
//! and the signed release document. [`verify`] repeats the admission checks
//! from those bytes alone, at the instant the receipt records.
//!
//! This is not a certificate of permanent machine custody, revocation status,
//! reference freshness, backend policy, or exclusive replica placement. A
//! replay shows what was verifiable at `verified_at`; whether that instant is
//! acceptable is for the caller's own clock to decide. It cannot establish
//! that the platform remains unrevoked later, nor replace a fresh
//! registry-head/publisher-history witness.

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::evidence::{self, AttestationPayload, EvidenceTee, TeeMeasurements};
use super::{reference, snp_collateral};

/// The receipt format this module writes and the only one it reads.
pub const SCHEMA: &str = "gm.kubetee.snp-appraisal-receipt/1";

mod base64_bytes {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        STANDARD
            .decode(String::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrlReplay {
    pub generation: String,
    pub source: String,
    #[serde(with = "base64_bytes")]
    pub der: Vec<u8>,
    pub last_update: DateTime<Utc>,
    pub next_update: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceReplay {
    pub version: u64,
    /// The signed release document exactly as fetched.
    #[serde(with = "base64_bytes")]
    pub original_document: Vec<u8>,
    /// Lowercase hex SHA-256 of the document's signed canonical form.
    pub canonical_sha256: String,
}

/// A non-secret, self-contained input record for one already-admitted SNP
/// appraisal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppraisalReplay {
    pub schema: String,
    pub verified_at: DateTime<Utc>,
    /// The nonce sent, as lowercase hex.
    pub caller_nonce: String,
    /// The `/v1/attestation` response body exactly as served.
    #[serde(with = "base64_bytes")]
    pub attestation_response: Vec<u8>,
    /// The leaf certificate of the TLS connection the response arrived on.
    #[serde(with = "base64_bytes")]
    pub tls_leaf_der: Vec<u8>,
    pub crl: CrlReplay,
    pub reference: ReferenceReplay,
}

/// What a receipt's replay established at its `verified_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replayed {
    pub verified_at: DateTime<Utc>,
    pub pod: String,
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
    pub chip_id: [u8; 64],
    pub reference_version: u64,
    pub keyset_not_after: DateTime<Utc>,
}

impl AppraisalReplay {
    /// The receipt as JSON.
    ///
    /// # Errors
    ///
    /// Returns an error when the receipt cannot be encoded.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(self).context("encode the SNP appraisal receipt")
    }
}

/// Repeat, from `receipt` alone, every check that admitted the connection it
/// records, at the receipt's own `verified_at` and against `KubeTEE`'s pinned
/// release-document signing key.
///
/// # Errors
///
/// Returns the first check that fails: the receipt format, the v2 binding and
/// TLS-key custody, the AMD chain and report signature, the report policy and
/// firmware floor, the `InitData` digest, the `key_possession` signature, the
/// signed release document and its admission of the chip, release, policy and
/// TCB, or the ARK-issued CRL.
pub fn verify(receipt: &[u8]) -> Result<Replayed> {
    verify_under(receipt, &reference::pinned_verifying_key()?)
}

pub(crate) fn verify_under(receipt: &[u8], document_key: &VerifyingKey) -> Result<Replayed> {
    let receipt: AppraisalReplay = serde_json::from_value(
        crate::strict_json::parse_unique_json(receipt)
            .context("parse the SNP appraisal receipt as duplicate-free JSON")?,
    )
    .context("decode the SNP appraisal receipt")?;
    ensure!(
        receipt.schema == SCHEMA,
        "SNP appraisal receipt schema is {:?}, expected {SCHEMA:?}",
        receipt.schema
    );
    let now = receipt.verified_at;
    let body = receipt.attestation_response.as_slice();
    let nonce = receipt.caller_nonce.as_str();

    let binding = evidence::BindingGuard::run(body, nonce, &receipt.tls_leaf_der, now)
        .context("kubetee.attestation.v2 binding")?;
    let payload: AttestationPayload =
        serde_json::from_slice(body).context("decode the receipt's attestation response")?;
    let root: Value =
        serde_json::from_slice(body).context("decode the receipt's attestation response")?;
    let EvidenceTee::Snp {
        snp,
        quote_report_data,
        vm_config,
    } = evidence::evidence_tee(&root).context("kubetee.attestation.v2 evidence shape")?
    else {
        bail!("SNP appraisal receipt does not hold SNP evidence");
    };
    let measurements = evidence::verify_attestation_snp(
        &payload,
        &snp,
        quote_report_data.as_deref(),
        &vm_config,
        nonce,
        &binding,
        now,
    )
    .context("kubetee.attestation.v2 SNP evidence")?;
    let TeeMeasurements::Snp(snp) = measurements else {
        bail!("SNP appraisal returned non-SNP measurements");
    };

    let document = reference::AuthenticatedDocument::parse_at(
        &receipt.reference.original_document,
        document_key,
        now,
    )
    .context("the receipt's signed release document")?;
    let matched = document
        .appraise_snp(&snp)
        .context("KubeTEE SNP authenticated reference appraisal")?;
    ensure!(
        matched.version == receipt.reference.version
            && hex::encode(matched.canonical_sha256) == receipt.reference.canonical_sha256,
        "SNP appraisal receipt misstates its release document"
    );

    let crl = snp_collateral::appraise_recorded(
        &snp.intermediate,
        &receipt.crl.der,
        &receipt.crl.source,
        now,
    )
    .context("required ARK-issued ASK intermediate revocation appraisal")?;
    ensure!(
        crl.generation == receipt.crl.generation
            && crl.last_update == receipt.crl.last_update
            && crl.next_update == receipt.crl.next_update,
        "SNP appraisal receipt misstates its CRL"
    );

    Ok(Replayed {
        verified_at: now,
        pod: payload.pod,
        measurement: snp.measurement,
        host_data: snp.host_data,
        chip_id: snp.chip_id,
        reference_version: matched.version,
        keyset_not_after: binding.not_after,
    })
}
