//! The signed receipt: `GET /v1/aci/receipts/{id}`.
//!
//! The ed25519 signature covers the JCS of the receipt without its
//! `signature` member, under a receipt key of the attested keyset. The
//! receipt names the model, the request and response body hashes, and the
//! upstream session the gateway verified for the request.

use ed25519_dalek::Signature;
use serde::Deserialize;
use serde_json::Value;

use crate::jcs;
use crate::phala_verify::gateway::VerifiedGateway;
use crate::phala_verify::{
    from_json, hex_array, malformed, parse_json, rejected, target, PhalaError, Target,
};

/// How far the receipt's `served_at` may fall before `sent_at` or after `now`,
/// in seconds: the clock skew allowed between the gateway and the verifier.
pub const SERVED_AT_SKEW: u64 = 60;

/// What a receipt must match: the model requested, the connection and time it
/// was sent on, the SHA-256 of the request bytes sent and the response bytes
/// received, and the time.
pub struct ReceiptExpectation<'a> {
    /// Model requested from the gateway.
    pub model: &'a str,
    /// SHA-256 of the TLS SPKI of the connection the request was sent on.
    pub connection_spki_sha256: [u8; 32],
    /// When the request was sent, in Unix seconds.
    pub sent_at: u64,
    /// Digest of the request body as sent.
    pub request_sha256: [u8; 32],
    /// Digest of the complete response body.
    pub response_sha256: [u8; 32],
    /// Verification time in Unix seconds.
    pub now: u64,
}

/// A receipt signed by the attested gateway for one request.
#[derive(Clone, Debug)]
pub struct VerifiedReceipt {
    pub(super) target: &'static Target,
    pub(super) session_id: String,
    pub(super) served_at: u64,
}

impl VerifiedReceipt {
    /// The upstream session the gateway verified; fetch and verify it next.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }
}

#[derive(Deserialize)]
struct Receipt {
    model: String,
    served_at: u64,
    event_log: Vec<ReceiptEvent>,
}

#[derive(Deserialize)]
struct ReceiptEvent {
    #[serde(rename = "type")]
    kind: String,
    body_hash: Option<String>,
    model_id: Option<String>,
    result: Option<String>,
    session_id: Option<String>,
}

/// Verify a receipt against the attested gateway and the request.
///
/// # Errors
///
/// Returns the first failing check as a [`PhalaError`].
pub fn verify_receipt(
    bytes: &[u8],
    gateway: &VerifiedGateway,
    expected: &ReceiptExpectation<'_>,
) -> Result<VerifiedReceipt, PhalaError> {
    let target = target(expected.model)
        .ok_or_else(|| rejected(format_args!("unknown model {}", expected.model)))?;
    if expected.sent_at > expected.now {
        return Err(rejected("request sent after the verification time"));
    }
    gateway.check_request(&expected.connection_spki_sha256, expected.sent_at)?;
    let receipt = check_signature(bytes, gateway)?;
    if receipt.served_at >= gateway.keyset_not_after {
        return Err(rejected("gateway keyset expired"));
    }
    let earliest = expected.sent_at.saturating_sub(SERVED_AT_SKEW);
    let latest = expected.now.saturating_add(SERVED_AT_SKEW);
    if !(earliest..=latest).contains(&receipt.served_at) {
        return Err(rejected("receipt served_at outside the request window"));
    }
    if receipt.model != target.model {
        return Err(rejected("receipt model"));
    }
    check_body_hash(&receipt, "request.received", &expected.request_sha256)?;
    check_body_hash(&receipt, "response.returned", &expected.response_sha256)?;
    let upstream = unique_event(&receipt, "upstream.verified")?;
    if upstream.result.as_deref() != Some("verified") {
        return Err(rejected("upstream check did not verify"));
    }
    if upstream.model_id != Some(target.canonical_model_id()) {
        return Err(rejected("upstream model"));
    }
    let session_id = upstream
        .session_id
        .clone()
        .ok_or_else(|| malformed("upstream.verified has no session_id"))?;
    let digest = session_id.len() == 64
        && session_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !digest {
        return Err(malformed(
            "upstream.verified session_id is not a SHA-256 hex digest",
        ));
    }
    Ok(VerifiedReceipt {
        target,
        session_id,
        served_at: receipt.served_at,
    })
}

fn check_signature(bytes: &[u8], gateway: &VerifiedGateway) -> Result<Receipt, PhalaError> {
    let Value::Object(mut fields) = parse_json("receipt", bytes)? else {
        return Err(malformed("receipt is not an object"));
    };
    let signature = fields
        .remove("signature")
        .and_then(|value| value.as_str().map(str::to_owned))
        .ok_or_else(|| malformed("receipt has no signature"))?;
    let signature: [u8; 64] = hex_array("receipt signature", &signature)?;
    let unsigned = Value::Object(fields);
    let canonical = jcs::canonical(&unsigned).map_err(malformed)?;
    let signature = Signature::from_bytes(&signature);
    let signed = gateway
        .receipt_keys
        .iter()
        .any(|key| key.verify_strict(canonical.as_bytes(), &signature).is_ok());
    if !signed {
        return Err(rejected("receipt signature"));
    }
    from_json("receipt", unsigned)
}

fn unique_event<'a>(receipt: &'a Receipt, kind: &str) -> Result<&'a ReceiptEvent, PhalaError> {
    let mut events = receipt.event_log.iter().filter(|event| event.kind == kind);
    match (events.next(), events.next()) {
        (Some(event), None) => Ok(event),
        _ => Err(rejected(format_args!("receipt must have one {kind} event"))),
    }
}

fn check_body_hash(receipt: &Receipt, kind: &str, expected: &[u8; 32]) -> Result<(), PhalaError> {
    let expected = format!("sha256:{}", hex::encode(expected));
    if unique_event(receipt, kind)?.body_hash.as_deref() != Some(expected.as_str()) {
        return Err(rejected(format_args!("receipt {kind} body hash")));
    }
    Ok(())
}
