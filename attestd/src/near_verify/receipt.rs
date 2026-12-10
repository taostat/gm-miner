//! The model's signed receipt for a chat completion, fetched after delivery.
//!
//! A `provider_tee` receipt is `<model>:<sha256(request)>:<sha256(response)>`
//! signed by the model key, where the request hash covers the exact envelope
//! bytes the model proxy received and the response hash the bytes it sent.
//! The text names no completion, so a receipt speaks about this completion
//! only when one of its hashes matches what attestd sent or received. Only
//! such a receipt, verified under the key attestd encrypted to, can
//! contradict the request; anything else proves nothing either way.

use anyhow::{bail, ensure, Context, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;

use crate::near_verify::e2ee::ModelKey;
use crate::near_verify::NearTarget;
use crate::tee_evidence::decode_hex;

/// A chat request on the wire, whose receipt is checked once it is answered.
#[derive(Clone, Copy, Debug)]
pub struct Pending {
    pub target: NearTarget,
    pub key: ModelKey,
    pub request_hash: [u8; 32],
}

impl Pending {
    #[must_use]
    pub fn answered(self, response_hash: [u8; 32]) -> Expected {
        Expected {
            target: self.target,
            key: self.key,
            request_hash: self.request_hash,
            response_hash,
        }
    }
}

/// What attestd knows about a request whose receipt it checks.
#[derive(Clone, Debug)]
pub struct Expected {
    pub target: NearTarget,
    pub key: ModelKey,
    pub request_hash: [u8; 32],
    /// SHA-256 of the response bytes as they arrived from the gateway.
    pub response_hash: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The model key signed this exact request.
    Verified,
    /// The receipt was not signed in the model TEE, so it proves nothing.
    NotModelSigned(String),
    /// The model key signed this completion for another model or for other
    /// request bytes.
    Contradicted(String),
}

#[derive(Deserialize)]
struct Receipt {
    text: String,
    signature: String,
    signing_address: String,
    signing_algo: String,
    signature_kind: Option<String>,
}

/// Check a `/v1/signature/{id}` body against the request attestd sent.
///
/// # Errors
///
/// Returns an error when the body is not a receipt the attested key signed
/// for this completion: an error object, malformed fields, another signer, an
/// invalid signature, or hashes that match neither side of this exchange.
pub fn check(body: &[u8], expected: &Expected) -> Result<Outcome> {
    let receipt: Receipt = serde_json::from_slice(body).context("decode NEAR receipt")?;
    let kind = receipt.signature_kind.unwrap_or_default();
    if kind != "provider_tee" {
        return Ok(Outcome::NotModelSigned(kind));
    }
    ensure!(receipt.signing_algo == "ed25519", "receipt is not ed25519");
    ensure!(
        decode_hex::<32>(&receipt.signing_address, "receipt signer")? == expected.key.ed25519(),
        "receipt is signed by {}, not the attested key",
        receipt.signing_address
    );
    let signature: [u8; 64] = decode_hex(&receipt.signature, "receipt signature")?;
    VerifyingKey::from_bytes(&expected.key.ed25519())
        .context("attested key")?
        .verify_strict(receipt.text.as_bytes(), &Signature::from_bytes(&signature))
        .context("receipt signature does not verify under the attested key")?;
    let mut parts = receipt.text.rsplitn(3, ':');
    let (Some(response_hash), Some(request_hash), Some(model)) =
        (parts.next(), parts.next(), parts.next())
    else {
        bail!("signed receipt text is not model:request:response");
    };
    let same_request =
        decode_hex::<32>(request_hash, "receipt request hash")? == expected.request_hash;
    let same_response =
        decode_hex::<32>(response_hash, "receipt response hash")? == expected.response_hash;
    ensure!(
        same_request || same_response,
        "receipt hashes match neither the request sent nor the response received; \
         it may belong to another completion"
    );
    let target = expected.target.model;
    if model != target {
        return Ok(Outcome::Contradicted(format!(
            "receipt names model {model:?}, not {target}"
        )));
    }
    if !same_request {
        return Ok(Outcome::Contradicted(
            "receipt for this response names other request bytes than attestd sent".to_owned(),
        ));
    }
    Ok(Outcome::Verified)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test fixtures fail the test")]
mod tests {
    use super::*;
    use crate::near_verify::e2ee::tests::{ModelSide, MODEL};
    use crate::near_verify::target_for_model;

    fn expected(model: &ModelSide) -> Expected {
        Expected {
            target: target_for_model(MODEL).unwrap(),
            key: model.key(),
            request_hash: [4; 32],
            response_hash: [5; 32],
        }
    }

    fn receipt(model: &ModelSide, text: &str, kind: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "text": text,
            "signature": model.sign(text),
            "signing_address": model.key().hex(),
            "signing_algo": "ed25519",
            "signature_kind": kind,
        }))
        .unwrap()
    }

    fn text(request_hash: [u8; 32], response_hash: [u8; 32]) -> String {
        format!(
            "{MODEL}:{}:{}",
            hex::encode(request_hash),
            hex::encode(response_hash)
        )
    }

    #[test]
    fn a_model_signed_receipt_for_this_request_verifies() {
        let model = ModelSide::new(7);
        let body = receipt(&model, &text([4; 32], [5; 32]), "provider_tee");
        assert_eq!(check(&body, &expected(&model)).unwrap(), Outcome::Verified);
    }

    #[test]
    fn a_receipt_for_this_response_but_other_request_bytes_fails() {
        let model = ModelSide::new(7);
        let body = receipt(&model, &text([6; 32], [5; 32]), "provider_tee");
        assert_eq!(
            check(&body, &expected(&model)).unwrap(),
            Outcome::Contradicted(
                "receipt for this response names other request bytes than attestd sent".to_owned()
            )
        );
    }

    #[test]
    fn a_receipt_for_another_completion_is_unverified_not_a_contradiction() {
        let model = ModelSide::new(7);
        let body = receipt(&model, &text([6; 32], [8; 32]), "provider_tee");
        let error = check(&body, &expected(&model)).unwrap_err();
        assert!(
            format!("{error:#}").contains("another completion"),
            "{error:#}"
        );
        let other_model = format!(
            "z-ai/glm-5.2:{}:{}",
            hex::encode([6; 32]),
            hex::encode([8; 32])
        );
        let body = receipt(&model, &other_model, "provider_tee");
        assert!(check(&body, &expected(&model)).is_err());
    }

    #[test]
    fn a_receipt_for_another_model_fails() {
        let model = ModelSide::new(7);
        let other = format!(
            "z-ai/glm-5.2:{}:{}",
            hex::encode([4; 32]),
            hex::encode([5; 32])
        );
        assert_eq!(
            check(&receipt(&model, &other, "provider_tee"), &expected(&model)).unwrap(),
            Outcome::Contradicted(format!("receipt names model \"z-ai/glm-5.2\", not {MODEL}"))
        );
    }

    #[test]
    fn a_receipt_signed_by_another_key_fails() {
        let model = ModelSide::new(7);
        let impostor = ModelSide::new(8);
        let body = receipt(&impostor, &text([4; 32], [5; 32]), "provider_tee");
        assert!(check(&body, &expected(&model)).is_err());
        let mut forged: serde_json::Value = serde_json::from_slice(&body).unwrap();
        forged["signing_address"] = serde_json::Value::from(model.key().hex());
        let forged = serde_json::to_vec(&forged).unwrap();
        let error = check(&forged, &expected(&model)).unwrap_err();
        assert!(
            format!("{error:#}").contains("does not verify"),
            "{error:#}"
        );
    }

    #[test]
    fn an_error_object_in_place_of_a_receipt_is_unverified() {
        let model = ModelSide::new(7);
        let body = br#"{"error_code":"STREAM_DISCONNECTED","message":"stream ended early"}"#;
        assert!(check(body, &expected(&model)).is_err());
    }

    #[test]
    fn a_gateway_receipt_proves_nothing_and_is_not_a_mismatch() {
        let model = ModelSide::new(7);
        let body = receipt(&model, "a:b", "gateway");
        assert_eq!(
            check(&body, &expected(&model)).unwrap(),
            Outcome::NotModelSigned("gateway".to_owned())
        );
    }

    #[test]
    fn a_receipt_with_a_malformed_hash_is_unverified() {
        let model = ModelSide::new(7);
        let expected = expected(&model);
        let malformed_request = format!("{MODEL}:zz:{}", hex::encode([5; 32]));
        let malformed_response = format!("{MODEL}:{}:zz", hex::encode([4; 32]));
        for text in [malformed_request, malformed_response] {
            let body = receipt(&model, &text, "provider_tee");
            let error = check(&body, &expected).unwrap_err();
            assert!(format!("{error:#}").contains("hash"), "{error:#}");
        }
    }
}
