//! The upstream session a receipt names: `GET /v1/aci/sessions/{id}`.
//!
//! The session id is `SHA-256(JCS(record))`, so the record is the one the
//! signed receipt named. Its evidence is the model CVM's `phala-direct`
//! attestation as the gateway received it: a TDX quote whose `report_data` is
//! `SHA-256(signing_address ‖ tls_cert_fingerprint) ‖ request_nonce`, the
//! dstack event log and served `app_compose`, and NVIDIA GPU evidence under
//! the same nonce. The record's own claims are not relied on.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dcap_qvl::quote::TDReport10;
use dcap_qvl::QuoteCollateralV3;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::jcs;
use crate::phala_verify::allow_list::{require_allowed, ALLOW_LIST_TTL};
use crate::phala_verify::cvm::{self, Workload};
use crate::phala_verify::event_log::{JsonEvent, MeasuredLog};
use crate::phala_verify::receipt::VerifiedReceipt;
use crate::phala_verify::weights::check_served_weights;
use crate::phala_verify::{
    from_json, hex_array, malformed, off_runtime, parse_json, rejected, App, ComposeAllowList,
    PhalaError, Target,
};
use crate::tee_evidence::nras::{self, Jwks};

pub(super) const DATA_URI_PREFIX: &str = "data:application/json;base64,";
const GPU_ARCH: &str = "BLACKWELL";
/// A receipt must be served within one hour of session establishment and
/// before the provider's own deadline.
pub const MAX_SESSION_AGE: u64 = 3600;

#[derive(Deserialize)]
struct Record {
    established_at: u64,
    expires_at: u64,
    channel_binding: Vec<ChannelBinding>,
    evidence: EvidenceRef,
}

#[derive(Deserialize)]
struct ChannelBinding {
    spki_sha256: String,
}

#[derive(Deserialize)]
struct EvidenceRef {
    data: String,
}

#[derive(Deserialize)]
struct Evidence {
    all_attestations: Vec<Attestation>,
}

#[derive(Deserialize)]
struct Attestation {
    quote: String,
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
    evidence_list: Vec<Value>,
}

/// What a parsed session is verified with: the receipt that named it, the
/// Intel collateral for [`Session::quote_hex`], NVIDIA's answer to
/// [`Session::nras_request`] with its signing keys, and the time.
pub struct SessionInputs<'a> {
    /// The verified receipt naming this session.
    pub receipt: &'a VerifiedReceipt,
    /// Intel collateral for the model quote.
    pub collateral: QuoteCollateralV3,
    /// NRAS v4 response for this session.
    pub nras_response: &'a Value,
    /// NVIDIA signing keys for the response.
    pub jwks: &'a Jwks,
    /// Verification time in Unix seconds.
    pub now: u64,
    /// An earlier result for this session. Its allow-list answer is reused
    /// while it is younger than [`ALLOW_LIST_TTL`] and names the same compose.
    pub cached: Option<&'a VerifiedSession>,
}

/// Why a [`VerifiedSession`] does not cover a receipt, by what the caller
/// does next.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CoverageError {
    /// Call [`VerifiedSession::refresh_allow_list`], then check again.
    #[error("session compose allow-list answer is stale")]
    StaleAllowList,
    /// Fetch and verify the session again with [`Session::verify`].
    #[error("{0}")]
    Reverify(&'static str),
    /// The receipt is not this session's; reject it.
    #[error("{0}")]
    Reject(&'static str),
}

impl From<CoverageError> for PhalaError {
    fn from(error: CoverageError) -> Self {
        rejected(error)
    }
}

/// A session whose evidence verified for one target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSession {
    session_id: String,
    target: &'static Target,
    pub(super) established_at: u64,
    pub(super) deadline: u64,
    pub(super) evidence_expires_at: u64,
    pub(super) compose_hash: [u8; 32],
    /// The approved app the session's CVM measured.
    app: &'static App,
    /// When that app's contract last allowed the compose hash.
    allowed_at: u64,
}

impl VerifiedSession {
    /// Check that this session covers `receipt`: the receipt names it for the
    /// same target, was served in `established_at..deadline`, the session's
    /// Intel and NVIDIA appraisals are still valid at `now`, and the app
    /// contract allowed its compose less than [`ALLOW_LIST_TTL`] before `now`
    /// (see [`VerifiedSession::refresh_allow_list`]).
    ///
    /// # Errors
    ///
    /// Returns a [`CoverageError`] naming what the caller does next.
    pub fn covers(&self, receipt: &VerifiedReceipt, now: u64) -> Result<(), CoverageError> {
        if receipt.session_id() != self.session_id || receipt.target != self.target {
            return Err(CoverageError::Reject(
                "receipt names another session or model",
            ));
        }
        if !(self.established_at..self.deadline).contains(&receipt.served_at) {
            return Err(CoverageError::Reverify(
                "receipt served outside the session window",
            ));
        }
        if now >= self.evidence_expires_at {
            return Err(CoverageError::Reverify("session appraisal expired"));
        }
        if !self.allow_list_fresh(now) {
            return Err(CoverageError::StaleAllowList);
        }
        Ok(())
    }

    fn allow_list_fresh(&self, now: u64) -> bool {
        (self.allowed_at..self.allowed_at.saturating_add(ALLOW_LIST_TTL)).contains(&now)
    }

    /// Ask the app contract again whether it allows the session's compose,
    /// and on success restart the [`ALLOW_LIST_TTL`] from `now`. An answer
    /// still fresh at `now` is kept without a lookup. Callers sharing a
    /// session should refresh one copy of it.
    ///
    /// # Errors
    ///
    /// Rejects a compose the contract no longer allows; a failed lookup is
    /// [`PhalaError::Unavailable`]. Either way the previous answer stays as
    /// old as it was.
    pub async fn refresh_allow_list(
        &mut self,
        allow_list: &dyn ComposeAllowList,
        now: u64,
    ) -> Result<(), PhalaError> {
        if self.allow_list_fresh(now) {
            return Ok(());
        }
        require_allowed(allow_list, self.app, self.compose_hash).await?;
        self.allowed_at = now;
        Ok(())
    }
}

#[cfg(test)]
impl VerifiedSession {
    pub(super) fn set_target(&mut self, target: &'static Target) {
        self.target = target;
    }

    pub(super) fn set_app(&mut self, app: &'static App) {
        self.app = app;
    }
}

/// A session record that hashes to the id a receipt names.
pub struct Session {
    id: String,
    record: Record,
    attestation: Attestation,
    nonce: [u8; 32],
    gpus: NvidiaPayload,
}

impl Session {
    /// Parse the session record `receipt` names.
    ///
    /// # Errors
    ///
    /// Rejects a record that does not hash to the receipt's session id, and
    /// returns [`PhalaError::Malformed`] for one that does not parse.
    pub fn parse(bytes: &[u8], receipt: &VerifiedReceipt) -> Result<Self, PhalaError> {
        let value: Value = parse_json("session", bytes)?;
        let canonical = jcs::canonical(&value).map_err(malformed)?;
        let id = hex::encode(Sha256::digest(canonical.as_bytes()));
        if id != receipt.session_id() {
            return Err(rejected("session record does not hash to its id"));
        }
        let record: Record = from_json("session", value)?;
        let encoded = record
            .evidence
            .data
            .strip_prefix(DATA_URI_PREFIX)
            .ok_or_else(|| malformed("session evidence is not a base64 JSON data URI"))?;
        let decoded = STANDARD
            .decode(encoded)
            .map_err(|_| malformed("session evidence is not base64"))?;
        let evidence: Evidence = parse_json("session evidence", &decoded)?;
        let Ok([attestation]) = <[Attestation; 1]>::try_from(evidence.all_attestations) else {
            return Err(malformed(
                "session evidence must hold exactly one attestation",
            ));
        };
        let gpus = parse_json("nvidia_payload", attestation.nvidia_payload.as_bytes())?;
        let nonce = hex_array("request_nonce", &attestation.request_nonce)?;
        Ok(Self {
            id,
            record,
            attestation,
            nonce,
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
    /// Rejects evidence that is incomplete or not Blackwell.
    pub fn nras_request(&self) -> Result<Value, PhalaError> {
        if self.gpus.evidence_list.is_empty() {
            return Err(rejected("GPU evidence is empty"));
        }
        nras::v4_request(
            &self.gpus.evidence_list,
            &self.attestation.request_nonce,
            GPU_ARCH,
        )
        .map_err(|error| rejected(format_args!("GPU evidence: {error:#}")))
    }

    /// Verify the session for `inputs.receipt`.
    ///
    /// # Errors
    ///
    /// Returns the first failing check as a [`PhalaError`].
    pub async fn verify(
        &self,
        inputs: SessionInputs<'_>,
        allow_list: &dyn ComposeAllowList,
    ) -> Result<VerifiedSession, PhalaError> {
        let SessionInputs {
            receipt,
            collateral,
            nras_response,
            jwks,
            now,
            cached,
        } = inputs;
        let target = receipt.target;
        self.nras_request()?;
        let quote_hex = self.attestation.quote.clone();
        let quote = off_runtime(move || cvm::verify_quote(&quote_hex, collateral, now)).await?;
        self.check_binding(&quote.td.report_data)?;
        let workload = self.check_workload(&quote.td, target)?;
        let count = self.gpus.evidence_list.len();
        if count == 0 || count != workload.reference.gpu_count {
            return Err(rejected("GPU evidence does not cover the measured GPUs"));
        }
        let (response, jwks) = (nras_response.clone(), jwks.clone());
        let nonce = self.attestation.request_nonce.clone();
        let gpus_expire = off_runtime(move || {
            nras::appraise_v4(&response, &jwks, &nonce, count, now)
                .map_err(|error| rejected(format_args!("NVIDIA NRAS: {error:#}")))
        })
        .await?;
        let established_at = self.record.established_at;
        let reusable = cached.filter(|cached| {
            cached.session_id == self.id
                && cached.target == target
                && cached.app == workload.app
                && cached.compose_hash == workload.compose_hash
                && cached.allow_list_fresh(now)
        });
        let verified = VerifiedSession {
            session_id: self.id.clone(),
            target,
            established_at,
            deadline: self
                .record
                .expires_at
                .min(established_at.saturating_add(MAX_SESSION_AGE)),
            evidence_expires_at: quote.collateral_expires.min(gpus_expire),
            compose_hash: workload.compose_hash,
            app: workload.app,
            allowed_at: reusable.map_or(now, |cached| cached.allowed_at),
        };
        verified.covers(receipt, now)?;
        if reusable.is_none() {
            require_allowed(allow_list, workload.app, workload.compose_hash).await?;
        }
        Ok(verified)
    }

    fn check_workload(
        &self,
        td: &TDReport10,
        target: &'static Target,
    ) -> Result<Workload<'static>, PhalaError> {
        let tcb_info = &self.attestation.info.tcb_info;
        let log = MeasuredLog::new(&tcb_info.event_log)?;
        let workload = cvm::check_workload(td, &log, target.apps)?;
        check_served_weights(&tcb_info.app_compose, &workload.compose_hash, target)?;
        Ok(workload)
    }

    fn check_binding(&self, quoted: &[u8; 64]) -> Result<(), PhalaError> {
        let attestation = &self.attestation;
        let address: [u8; 20] = hex_array("signing_address", &attestation.signing_address)?;
        let fingerprint: [u8; 32] =
            hex_array("tls_cert_fingerprint", &attestation.tls_cert_fingerprint)?;
        let mut expected = [0_u8; 64];
        expected[..32].copy_from_slice(&Sha256::digest([&address[..], &fingerprint].concat()));
        expected[32..].copy_from_slice(&self.nonce);
        if *quoted != expected {
            return Err(rejected("session report_data"));
        }
        let [binding] = self.record.channel_binding.as_slice() else {
            return Err(rejected("session must have one channel binding"));
        };
        let bound: [u8; 32] = hex_array("channel spki_sha256", &binding.spki_sha256)?;
        if bound != fingerprint {
            return Err(rejected("channel binding is not the attested TLS key"));
        }
        Ok(())
    }
}
