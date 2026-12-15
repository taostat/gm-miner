//! The upstream session a receipt names: `GET /v1/aci/sessions/{id}`.
//!
//! The session id is `SHA-256(JCS(record))`, so the record is the one the
//! signed receipt named. Its evidence is the model CVM's `phala-direct`
//! attestation as the gateway received it: a TDX quote whose `report_data` is
//! `SHA-256(signing_address ‖ tls_cert_fingerprint) ‖ request_nonce`, the
//! dstack event log and app compose, and NVIDIA GPU evidence under the same
//! nonce. The record's own claims are not relied on.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dcap_qvl::QuoteCollateralV3;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::phala_verify::cvm::{self, hex_array};
use crate::phala_verify::error::PhalaError;
use crate::phala_verify::event_log::{JsonEvent, MeasuredLog};
use crate::phala_verify::references::Reference;
use crate::phala_verify::{jcs, kms, Target, VERIFIER_ID};
use crate::strict_json::parse_unique_json;
use crate::tee_evidence::nras::{self, Jwks};

const DOCUMENT: &str = "session";
const DATA_URI_PREFIX: &str = "data:application/json;base64,";
const CHANNEL_BINDING_TYPE: &str = "tls_spki_sha256";
const GPU_ARCH: &str = "BLACKWELL";
/// The oldest session evidence accepted, in seconds.
pub const MAX_SESSION_AGE: u64 = 3600;

#[derive(Deserialize)]
struct Record {
    verifier_id: String,
    endpoint: String,
    established_at: u64,
    expires_at: u64,
    channel_binding: Vec<ChannelBinding>,
    identity: Identity,
    evidence: EvidenceRef,
}

#[derive(Deserialize)]
struct ChannelBinding {
    #[serde(rename = "type")]
    kind: String,
    origin: String,
    spki_sha256: String,
}

#[derive(Deserialize)]
struct Identity {
    signing_address: String,
}

#[derive(Deserialize)]
struct EvidenceRef {
    data: String,
    digest: String,
}

#[derive(Deserialize)]
struct Evidence {
    all_attestations: Vec<Attestation>,
}

#[derive(Deserialize)]
struct Attestation {
    quote: String,
    intel_quote: String,
    request_nonce: String,
    signing_address: String,
    tls_cert_fingerprint: String,
    nvidia_payload: String,
    info: Info,
}

#[derive(Deserialize)]
struct Info {
    tcb_info: TcbInfo,
}

#[derive(Deserialize)]
struct TcbInfo {
    app_compose: String,
    event_log: Vec<JsonEvent>,
}

#[derive(Deserialize)]
struct NvidiaPayload {
    arch: String,
    nonce: String,
    evidence_list: Vec<Value>,
}

/// What a parsed session is verified with: the receipt's target and
/// `served_at`, the Intel collateral for [`Session::quote_hex`], NVIDIA's
/// answer to [`Session::nras_request`] with its signing keys, and the time.
pub struct SessionInputs<'a> {
    pub target: &'a Target,
    pub served_at: u64,
    pub collateral: QuoteCollateralV3,
    pub nras_response: &'a Value,
    pub jwks: &'a Jwks,
    pub now: u64,
}

/// A session whose evidence verified; cache it until `expires_at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedSession {
    pub expires_at: u64,
}

/// A session record whose id and evidence digest check out.
pub struct Session {
    record: Record,
    attestation: Attestation,
    gpus: NvidiaPayload,
}

impl Session {
    /// Parse a session record fetched as `session_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PhalaError::SessionId`], [`PhalaError::VerifierId`],
    /// [`PhalaError::EvidenceDigest`] or [`PhalaError::GpuNonce`], or
    /// [`PhalaError::Malformed`] for a record that does not parse.
    pub fn parse(bytes: &[u8], session_id: &str) -> Result<Self, PhalaError> {
        let value = parse_unique_json(bytes).map_err(malformed)?;
        let canonical = jcs::canonical(&value).map_err(malformed)?;
        if hex::encode(Sha256::digest(canonical.as_bytes())) != session_id {
            return Err(PhalaError::SessionId);
        }
        let record: Record = serde_json::from_value(value).map_err(malformed)?;
        if record.verifier_id != VERIFIER_ID {
            return Err(PhalaError::VerifierId(record.verifier_id));
        }
        let evidence = decode_evidence(&record.evidence)?;
        let Ok([attestation]) = <[Attestation; 1]>::try_from(evidence.all_attestations) else {
            return Err(malformed("evidence must hold exactly one attestation"));
        };
        let gpus: NvidiaPayload = parse_unique_json(attestation.nvidia_payload.as_bytes())
            .ok()
            .and_then(|value| serde_json::from_value(value).ok())
            .ok_or_else(|| malformed("nvidia_payload does not parse"))?;
        if gpus.nonce != attestation.request_nonce {
            return Err(PhalaError::GpuNonce);
        }
        Ok(Self {
            record,
            attestation,
            gpus,
        })
    }

    /// The model CVM's TDX quote, for fetching its collateral.
    #[must_use]
    pub fn quote_hex(&self) -> &str {
        &self.attestation.quote
    }

    /// The NRAS v4 request for the session's GPU evidence.
    ///
    /// # Errors
    ///
    /// Returns [`PhalaError::GpuEvidence`] when the evidence is not complete
    /// Blackwell evidence.
    pub fn nras_request(&self) -> Result<Value, PhalaError> {
        self.check_arch()?;
        nras::nras_request(
            &self.gpus.evidence_list,
            &self.attestation.request_nonce,
            GPU_ARCH,
        )
        .map_err(|error| PhalaError::GpuEvidence(format!("{error:#}")))
    }

    fn check_arch(&self) -> Result<(), PhalaError> {
        if self.gpus.arch != GPU_ARCH {
            return Err(PhalaError::GpuEvidence(format!(
                "{} is not {GPU_ARCH}",
                self.gpus.arch
            )));
        }
        Ok(())
    }

    /// Verify the session for a receipt served at `served_at`.
    ///
    /// # Errors
    ///
    /// Returns the first failing check as a [`PhalaError`].
    pub fn verify(&self, inputs: SessionInputs<'_>) -> Result<VerifiedSession, PhalaError> {
        let SessionInputs {
            target,
            served_at,
            collateral,
            nras_response,
            jwks,
            now,
        } = inputs;
        self.check_freshness(served_at, now)?;
        let attestation = &self.attestation;
        if attestation.intel_quote != attestation.quote {
            return Err(malformed("intel_quote differs from quote"));
        }
        let quote = cvm::verify_quote(&attestation.quote, collateral, now)?;
        self.check_binding(&quote.td.report_data)?;
        let log = MeasuredLog::new(&attestation.info.tcb_info.event_log)?;
        let reference = cvm::check_measurements(&quote.td, &log)?;
        cvm::check_compose(
            &log,
            &attestation.info.tcb_info.app_compose,
            target.compose_hashes,
        )?;
        kms::root_of_key_provider(log.runtime_event("key-provider")?)?;
        let gpus_expire = self.check_gpus(reference, nras_response, jwks, now)?;
        Ok(VerifiedSession {
            expires_at: self
                .record
                .expires_at
                .min(self.record.established_at + MAX_SESSION_AGE)
                .min(gpus_expire)
                .min(quote.collateral_expires),
        })
    }

    fn check_freshness(&self, served_at: u64, now: u64) -> Result<(), PhalaError> {
        let established_at = self.record.established_at;
        let expires_at = self.record.expires_at;
        if !(established_at..=expires_at).contains(&served_at) {
            return Err(PhalaError::SessionWindow);
        }
        if now < established_at || now - established_at > MAX_SESSION_AGE || now > expires_at {
            return Err(PhalaError::SessionStale);
        }
        Ok(())
    }

    fn check_binding(&self, quoted: &[u8; 64]) -> Result<(), PhalaError> {
        let attestation = &self.attestation;
        let address: [u8; 20] =
            hex_array(DOCUMENT, "signing_address", &attestation.signing_address)?;
        let fingerprint: [u8; 32] = hex_array(
            DOCUMENT,
            "tls_cert_fingerprint",
            &attestation.tls_cert_fingerprint,
        )?;
        let nonce: [u8; 32] = hex_array(DOCUMENT, "request_nonce", &attestation.request_nonce)?;
        let mut expected = [0_u8; 64];
        expected[..32].copy_from_slice(&Sha256::digest([&address[..], &fingerprint].concat()));
        expected[32..].copy_from_slice(&nonce);
        if *quoted != expected {
            return Err(PhalaError::ReportData("session quote"));
        }
        let identity: [u8; 20] = hex_array(
            DOCUMENT,
            "identity.signing_address",
            &self.record.identity.signing_address,
        )?;
        let [binding] = self.record.channel_binding.as_slice() else {
            return Err(PhalaError::ChannelBinding);
        };
        let bound: [u8; 32] = hex_array(DOCUMENT, "channel spki_sha256", &binding.spki_sha256)?;
        if identity != address
            || binding.kind != CHANNEL_BINDING_TYPE
            || binding.origin != self.record.endpoint
            || bound != fingerprint
        {
            return Err(PhalaError::ChannelBinding);
        }
        Ok(())
    }

    fn check_gpus(
        &self,
        reference: &Reference,
        nras_response: &Value,
        jwks: &Jwks,
        now: u64,
    ) -> Result<u64, PhalaError> {
        self.check_arch()?;
        let count = self.gpus.evidence_list.len();
        if reference.gpu_count == 0 || count != reference.gpu_count {
            return Err(PhalaError::GpuEvidence(format!(
                "{count} GPUs attested, {} carries {}",
                reference.name, reference.gpu_count
            )));
        }
        nras::appraise_v4(
            nras_response,
            jwks,
            &self.attestation.request_nonce,
            count,
            now,
        )
        .map_err(|error| PhalaError::Nras(format!("{error:#}")))
    }
}

fn decode_evidence(evidence: &EvidenceRef) -> Result<Evidence, PhalaError> {
    let encoded = evidence
        .data
        .strip_prefix(DATA_URI_PREFIX)
        .ok_or_else(|| malformed("evidence is not a base64 JSON data URI"))?;
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| malformed("evidence data is not base64"))?;
    if format!("sha256:{}", hex::encode(Sha256::digest(&bytes))) != evidence.digest {
        return Err(PhalaError::EvidenceDigest);
    }
    let value = parse_unique_json(&bytes).map_err(malformed)?;
    serde_json::from_value(value).map_err(malformed)
}

fn malformed(detail: impl std::fmt::Display) -> PhalaError {
    PhalaError::malformed(DOCUMENT, detail)
}
