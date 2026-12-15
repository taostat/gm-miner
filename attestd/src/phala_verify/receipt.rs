//! The signed receipt: `GET /v1/aci/receipts/{id}`.
//!
//! The ed25519 signature covers the JCS of the receipt without its
//! `signature` member, under the receipt key of the attested keyset. The
//! receipt names that keyset, the request and response body hashes, and the
//! one upstream session the gateway verified for the request.

use ed25519_dalek::Signature;
use serde::Deserialize;
use serde_json::Value;

use crate::phala_verify::cvm::hex_array;
use crate::phala_verify::error::PhalaError;
use crate::phala_verify::gateway::VerifiedGateway;
use crate::phala_verify::{jcs, Target, CHAT_COMPLETIONS};
use crate::strict_json::parse_unique_json;

const DOCUMENT: &str = "receipt";
const API_VERSION: &str = "aci/1";
const METHOD: &str = "POST";
const REQUEST_RECEIVED: &str = "request.received";
const RESPONSE_RETURNED: &str = "response.returned";
const UPSTREAM_VERIFIED: &str = "upstream.verified";
const VERIFIED: &str = "verified";
/// How far `served_at` may sit from the verifier's clock, in seconds.
pub const SERVED_AT_SKEW: u64 = 300;

/// What a receipt must match: the target requested, the SHA-256 of the
/// request bytes sent and the response bytes received, and the time.
pub struct ReceiptExpectation<'a> {
    pub target: &'a Target,
    pub request_sha256: [u8; 32],
    pub response_sha256: [u8; 32],
    pub now: u64,
}

/// A receipt signed by the attested gateway for this request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReceipt {
    pub receipt_id: String,
    /// The upstream session the gateway verified; fetch and verify it next.
    pub session_id: String,
    pub served_at: u64,
}

#[derive(Deserialize)]
struct Receipt {
    api_version: String,
    endpoint: String,
    method: String,
    model: String,
    key_id: String,
    #[serde(rename = "receipt_id")]
    id: String,
    served_at: u64,
    workload_keyset_digest: String,
    event_log: Vec<ReceiptEvent>,
}

#[derive(Deserialize)]
struct ReceiptEvent {
    #[serde(rename = "type")]
    kind: String,
    body_hash: Option<String>,
    model_id: Option<String>,
    required: Option<bool>,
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
    let receipt = check_signature(bytes, gateway)?;
    check_fields(&receipt, gateway, expected.target)?;
    check_body_hash(&receipt, REQUEST_RECEIVED, &expected.request_sha256)?;
    check_body_hash(&receipt, RESPONSE_RETURNED, &expected.response_sha256)?;
    let session_id = upstream_session(&receipt, expected.target)?;
    if receipt.served_at.abs_diff(expected.now) > SERVED_AT_SKEW {
        return Err(PhalaError::ServedAt);
    }
    Ok(VerifiedReceipt {
        receipt_id: receipt.id,
        session_id,
        served_at: receipt.served_at,
    })
}

fn check_signature(bytes: &[u8], gateway: &VerifiedGateway) -> Result<Receipt, PhalaError> {
    let value = parse_unique_json(bytes).map_err(|error| PhalaError::malformed(DOCUMENT, error))?;
    let Value::Object(mut fields) = value else {
        return Err(PhalaError::malformed(DOCUMENT, "not an object"));
    };
    let signature = fields
        .remove("signature")
        .and_then(|value| value.as_str().map(str::to_owned))
        .ok_or_else(|| PhalaError::malformed(DOCUMENT, "no signature"))?;
    let signature: [u8; 64] = hex_array(DOCUMENT, "signature", &signature)?;
    let unsigned = Value::Object(fields);
    let canonical =
        jcs::canonical(&unsigned).map_err(|detail| PhalaError::malformed(DOCUMENT, detail))?;
    gateway
        .receipt_key
        .verify_strict(canonical.as_bytes(), &Signature::from_bytes(&signature))
        .map_err(|_| PhalaError::ReceiptSignature)?;
    serde_json::from_value(unsigned).map_err(|error| PhalaError::malformed(DOCUMENT, error))
}

fn check_fields(
    receipt: &Receipt,
    gateway: &VerifiedGateway,
    target: &Target,
) -> Result<(), PhalaError> {
    let checks = [
        ("api_version", receipt.api_version == API_VERSION),
        ("key_id", receipt.key_id == gateway.receipt_key_id),
        (
            "workload_keyset_digest",
            receipt.workload_keyset_digest == gateway.keyset_digest,
        ),
        ("model", receipt.model == target.model),
        ("endpoint", receipt.endpoint == CHAT_COMPLETIONS),
        ("method", receipt.method == METHOD),
    ];
    match checks.into_iter().find(|(_, matched)| !matched) {
        Some((field, _)) => Err(PhalaError::ReceiptField(field)),
        None => Ok(()),
    }
}

fn check_body_hash(
    receipt: &Receipt,
    kind: &'static str,
    expected: &[u8; 32],
) -> Result<(), PhalaError> {
    let expected = format!("sha256:{}", hex::encode(expected));
    let mut events = receipt.event_log.iter().filter(|event| event.kind == kind);
    let (Some(event), None) = (events.next(), events.next()) else {
        return Err(PhalaError::BodyHash(kind));
    };
    if event.body_hash.as_deref() != Some(expected.as_str()) {
        return Err(PhalaError::BodyHash(kind));
    }
    Ok(())
}

fn upstream_session(receipt: &Receipt, target: &Target) -> Result<String, PhalaError> {
    let mut events = receipt
        .event_log
        .iter()
        .filter(|event| event.kind == UPSTREAM_VERIFIED);
    let (Some(event), None) = (events.next(), events.next()) else {
        return Err(PhalaError::UpstreamVerified);
    };
    if event.required != Some(true) || event.result.as_deref() != Some(VERIFIED) {
        return Err(PhalaError::UpstreamVerified);
    }
    let model_id = event.model_id.as_deref().unwrap_or_default();
    if model_id != target.canonical_model_id {
        return Err(PhalaError::ModelId(model_id.to_owned()));
    }
    let session_id = event.session_id.clone().unwrap_or_default();
    let lower_hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if session_id.len() != 64 || !session_id.bytes().all(lower_hex) {
        return Err(PhalaError::malformed(
            DOCUMENT,
            "session_id is not 64 lowercase hex",
        ));
    }
    Ok(session_id)
}
