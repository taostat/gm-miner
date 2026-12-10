//! The model's signed receipt for a chat completion, fetched after delivery.
//!
//! A `provider_tee` receipt is `<model>:<sha256(request)>:<sha256(response)>`
//! signed by the model key, where the request hash covers the exact envelope
//! bytes the model proxy received. It must name the target, hash to the bytes
//! attestd encrypted and sent, and verify under the key it encrypted to.

use anyhow::{ensure, Context, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;

use crate::near_verify::e2ee::ModelKey;

/// What attestd knows about a request whose receipt it checks.
#[derive(Clone, Debug)]
pub struct Expected {
    pub model: &'static str,
    pub key: ModelKey,
    pub request_hash: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The model key signed this exact request.
    Verified,
    /// The receipt was not signed in the model TEE, so it proves nothing.
    NotModelSigned(String),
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
/// Returns an error when a model-signed receipt contradicts the request:
/// another signer, an invalid signature, another model or another request.
pub fn check(body: &[u8], expected: &Expected) -> Result<Outcome> {
    let receipt: Receipt = serde_json::from_slice(body).context("decode NEAR receipt")?;
    let kind = receipt.signature_kind.unwrap_or_default();
    if kind != "provider_tee" {
        return Ok(Outcome::NotModelSigned(kind));
    }
    ensure!(receipt.signing_algo == "ed25519", "receipt is not ed25519");
    ensure!(
        receipt
            .signing_address
            .trim_start_matches("0x")
            .eq_ignore_ascii_case(&expected.key.hex()),
        "receipt is signed by {}, not the attested key",
        receipt.signing_address
    );
    let signature: [u8; 64] = hex::decode(receipt.signature.trim_start_matches("0x"))
        .context("receipt signature is not hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("receipt signature is not 64 bytes"))?;
    VerifyingKey::from_bytes(&expected.key.ed25519())
        .context("attested key")?
        .verify_strict(receipt.text.as_bytes(), &Signature::from_bytes(&signature))
        .context("receipt signature does not verify under the attested key")?;
    let mut parts = receipt.text.rsplitn(3, ':');
    let (_response_hash, request_hash, model) = (parts.next(), parts.next(), parts.next());
    ensure!(
        model == Some(expected.model),
        "receipt names model {model:?}, not {}",
        expected.model
    );
    ensure!(
        request_hash
            .is_some_and(|hash| hash.eq_ignore_ascii_case(&hex::encode(expected.request_hash))),
        "receipt request hash differs from the envelope attestd sent"
    );
    Ok(Outcome::Verified)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test fixtures fail the test")]
mod tests {
    use super::*;
    use crate::near_verify::e2ee::tests::{ModelSide, MODEL};

    fn expected(model: &ModelSide) -> Expected {
        Expected {
            model: MODEL,
            key: model.key(),
            request_hash: [4; 32],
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

    fn text(request_hash: [u8; 32]) -> String {
        format!(
            "{MODEL}:{}:{}",
            hex::encode(request_hash),
            hex::encode([5; 32])
        )
    }

    #[test]
    fn a_model_signed_receipt_for_this_request_verifies() {
        let model = ModelSide::new(7);
        let body = receipt(&model, &text([4; 32]), "provider_tee");
        assert_eq!(check(&body, &expected(&model)).unwrap(), Outcome::Verified);
    }

    #[test]
    fn a_receipt_for_other_request_bytes_fails() {
        let model = ModelSide::new(7);
        let body = receipt(&model, &text([6; 32]), "provider_tee");
        let error = check(&body, &expected(&model)).unwrap_err();
        assert!(format!("{error:#}").contains("request hash"), "{error:#}");
    }

    #[test]
    fn a_receipt_for_another_model_fails() {
        let model = ModelSide::new(7);
        let other = format!(
            "z-ai/glm-5.2:{}:{}",
            hex::encode([4; 32]),
            hex::encode([5; 32])
        );
        assert!(check(&receipt(&model, &other, "provider_tee"), &expected(&model)).is_err());
    }

    #[test]
    fn a_receipt_signed_by_another_key_fails() {
        let model = ModelSide::new(7);
        let impostor = ModelSide::new(8);
        let body = receipt(&impostor, &text([4; 32]), "provider_tee");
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
    fn a_gateway_receipt_proves_nothing_and_is_not_a_mismatch() {
        let model = ModelSide::new(7);
        let body = receipt(&model, "a:b", "gateway");
        assert_eq!(
            check(&body, &expected(&model)).unwrap(),
            Outcome::NotModelSigned("gateway".to_owned())
        );
    }
}
