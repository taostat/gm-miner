//! Checks every dstack CVM gets: the quote, its measured boot and its compose.
//!
//! dstack measures firmware, kernel and command line into MRTD and RTMR0-2;
//! RTMR0 also reflects the VM's CPU, memory and GPU configuration, so each
//! hardware class has its own reference. gm authored the references from the
//! quotes captured on 2026-12-15 (`tests/fixtures/phala/`); a test pins the
//! file's SHA-256.

use std::sync::OnceLock;

use dcap_qvl::policy::QuoteClaims;
use dcap_qvl::quote::TDReport10;
use dcap_qvl::QuoteCollateralV3;
use serde::Deserialize;

use crate::phala_verify::event_log::MeasuredLog;
use crate::phala_verify::{malformed, parse_json, rejected, App, Kms, PhalaError};
use crate::tee_evidence;

pub(super) const REFERENCES: &[u8] =
    include_bytes!("../../references/phala/measurements-2026-12-15.json");

/// One measured dstack OS image on one hardware class.
#[derive(Deserialize)]
pub struct Reference {
    /// The GPUs this hardware class passes through.
    pub gpu_count: usize,
    mrtd: String,
    rtmr0: String,
    rtmr1: String,
    rtmr2: String,
}

impl Reference {
    fn registers(&self) -> [&str; 4] {
        [&self.mrtd, &self.rtmr0, &self.rtmr1, &self.rtmr2]
    }
}

/// A quote that passed DCAP and the `UpToDate` appraisal.
pub struct VerifiedQuote {
    /// Appraised TDX report.
    pub td: TDReport10,
    /// When the Intel collateral that appraised it expires.
    pub collateral_expires: u64,
}

/// Verify a hex TDX quote against `collateral` at `now` and appraise it.
///
/// # Errors
///
/// Rejects a quote that is not hex, fails Intel's chain of trust or the
/// appraisal, or whose collateral has expired.
pub fn verify_quote(
    quote_hex: &str,
    collateral: QuoteCollateralV3,
    now: u64,
) -> Result<VerifiedQuote, PhalaError> {
    let quote = hex::decode(quote_hex).map_err(|_| malformed("quote is not hex"))?;
    let claims = tee_evidence::verify_signature_chain(&quote, collateral, now)
        .map_err(|error| rejected(format_args!("TDX quote: {error:#}")))?;
    appraise(&claims, now)
}

pub(super) fn appraise(claims: &QuoteClaims, now: u64) -> Result<VerifiedQuote, PhalaError> {
    if now >= claims.earliest_expiration_date {
        return Err(rejected("Intel collateral expired"));
    }
    let td = *tee_evidence::appraise(claims, now)
        .map_err(|error| rejected(format_args!("TDX appraisal: {error:#}")))?;
    Ok(VerifiedQuote {
        td,
        collateral_expires: claims.earliest_expiration_date,
    })
}

/// What a CVM's measurements establish.
pub struct Workload<'a> {
    /// The approved app the CVM measured.
    pub app: &'a App,
    /// The compiled reference the boot matched.
    pub reference: &'static Reference,
    /// The measured compose hash.
    pub compose_hash: [u8; 32],
}

const REGISTERS: [&str; 4] = ["MRTD", "RTMR0", "RTMR1", "RTMR2"];

/// Require the log to replay to the quote's RTMR0-3, the quote's MRTD and
/// RTMR0-2 to match a compiled reference, and the log to measure the id of
/// one of `apps` and that app's KMS.
///
/// # Errors
///
/// Rejects a log that does not replay, unknown measurements, an app not in
/// `apps` (so always when `apps` is empty), and another KMS.
pub fn check_workload<'a>(
    td: &TDReport10,
    log: &MeasuredLog,
    apps: &'a [App],
) -> Result<Workload<'a>, PhalaError> {
    if log.registers() != [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3] {
        return Err(rejected("event log does not replay to the quoted RTMRs"));
    }
    let reference = match_reference(&[td.mr_td, td.rt_mr0, td.rt_mr1, td.rt_mr2])?;
    let measured = hex::encode(log.runtime_event("app-id")?);
    let Some(app) = apps.iter().find(|app| app.id == measured) else {
        return Err(rejected(format_args!(
            "measured app-id {measured} is not an approved app"
        )));
    };
    require_key_provider(log.runtime_event("key-provider")?, &app.kms)?;
    let compose_hash = log
        .runtime_event("compose-hash")?
        .try_into()
        .map_err(|_| malformed("compose-hash is not 32 bytes"))?;
    Ok(Workload {
        app,
        reference,
        compose_hash,
    })
}

/// Require a measured `key-provider` payload, `{"name":"kms","id":"<CA>"}`,
/// to name `kms`.
pub(super) fn require_key_provider(payload: &[u8], kms: &Kms) -> Result<(), PhalaError> {
    #[derive(Deserialize)]
    struct KeyProvider {
        name: String,
        id: String,
    }
    match parse_json::<KeyProvider>("key-provider", payload) {
        Ok(provider) if provider.name == "kms" && provider.id == kms.ca_pubkey => Ok(()),
        _ => Err(rejected(format_args!(
            "key provider is not Phala's {} KMS",
            kms.slug
        ))),
    }
}

pub(super) fn match_reference(measured: &[[u8; 48]; 4]) -> Result<&'static Reference, PhalaError> {
    let measured = measured.map(hex::encode);
    let mut closest = REGISTERS.to_vec();
    for known in references()? {
        let mut differing = Vec::new();
        for ((reference, value), name) in known.registers().iter().zip(&measured).zip(REGISTERS) {
            if *reference != value {
                differing.push(name);
            }
        }
        if differing.is_empty() {
            return Ok(known);
        }
        if differing.len() < closest.len() {
            closest = differing;
        }
    }
    Err(rejected(format_args!(
        "unknown measurements: {} differ from the closest reference",
        closest.join(", ")
    )))
}

fn references() -> Result<&'static [Reference], PhalaError> {
    static PARSED: OnceLock<Result<Vec<Reference>, PhalaError>> = OnceLock::new();
    PARSED
        .get_or_init(|| {
            serde_json::from_slice(REFERENCES)
                .map_err(|error| malformed(format_args!("compiled references: {error}")))
        })
        .as_deref()
        .map_err(Clone::clone)
}
