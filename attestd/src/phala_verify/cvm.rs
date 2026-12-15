//! Checks every dstack CVM gets: the quote, its measured boot and its compose.

use dcap_qvl::quote::TDReport10;
use dcap_qvl::QuoteCollateralV3;
use sha2::{Digest as _, Sha256};

use crate::phala_verify::error::PhalaError;
use crate::phala_verify::event_log::MeasuredLog;
use crate::phala_verify::references::{self, Reference};
use crate::tee_evidence;

const REGISTERS: [&str; 4] = ["RTMR0", "RTMR1", "RTMR2", "RTMR3"];

/// A quote that passed DCAP and the `UpToDate` appraisal.
pub struct VerifiedQuote {
    pub td: TDReport10,
    /// When the Intel collateral that appraised it expires.
    pub collateral_expires: u64,
}

/// Verify a hex TDX quote against `collateral` at `now` and appraise it.
///
/// # Errors
///
/// Returns [`PhalaError::Quote`] when the quote is not hex, fails Intel's
/// chain of trust, or fails the appraisal.
pub fn verify_quote(
    quote_hex: &str,
    collateral: QuoteCollateralV3,
    now: u64,
) -> Result<VerifiedQuote, PhalaError> {
    let quote = hex::decode(quote_hex).map_err(|_| PhalaError::Quote("not hex".to_owned()))?;
    let claims = tee_evidence::verify_signature_chain(&quote, collateral, now)
        .map_err(|error| PhalaError::Quote(format!("{error:#}")))?;
    let td = *tee_evidence::appraise(&claims, now)
        .map_err(|error| PhalaError::Quote(format!("{error:#}")))?;
    Ok(VerifiedQuote {
        td,
        collateral_expires: claims.earliest_expiration_date,
    })
}

/// Require the log to replay to the quote's RTMR0-3 and the quote's MRTD and
/// RTMR0-2 to match a compiled reference.
///
/// # Errors
///
/// Returns [`PhalaError::Register`] naming the first register the log does
/// not reproduce, or [`PhalaError::Measurement`].
pub fn check_measurements(
    td: &TDReport10,
    log: &MeasuredLog,
) -> Result<&'static Reference, PhalaError> {
    let quoted = [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3];
    for ((replayed, quoted), name) in log.registers().iter().zip(quoted).zip(REGISTERS) {
        if *replayed != quoted {
            return Err(PhalaError::Register(name));
        }
    }
    references::match_td(td)
}

/// Require the measured `compose-hash` to be `SHA-256(app_compose)` and on
/// `allowed`.
///
/// # Errors
///
/// Returns [`PhalaError::ComposeHash`] or [`PhalaError::ComposeNotAllowed`].
pub fn check_compose(
    log: &MeasuredLog,
    app_compose: &str,
    allowed: &[&str],
) -> Result<(), PhalaError> {
    let measured = hex::encode(log.runtime_event("compose-hash")?);
    if measured != hex::encode(Sha256::digest(app_compose.as_bytes())) {
        return Err(PhalaError::ComposeHash);
    }
    if !allowed.contains(&measured.as_str()) {
        return Err(PhalaError::ComposeNotAllowed(measured));
    }
    Ok(())
}

/// Decode a fixed-length hex field.
///
/// # Errors
///
/// Returns [`PhalaError::Malformed`] naming `field`.
pub fn hex_array<const N: usize>(
    document: &'static str,
    field: &str,
    value: &str,
) -> Result<[u8; N], PhalaError> {
    hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| PhalaError::malformed(document, format!("{field} is not {N} hex bytes")))
}
