//! Phala's published dstack KMS roots and the key-custody signature chain.
//!
//! The roots file is the verbatim body of
//! `GET cloud-api.phala.network/api/v1/kms`, fetched 2026-12-15, and its
//! SHA-256 is pinned by a test. A CVM measures its KMS as the RTMR3 `key-provider`
//! event, `{"name":"kms","id":"<CA SPKI hex>"}`; the CA key names the root.
//!
//! dstack's `GetKey` returns a two-link chain of recoverable secp256k1
//! signatures over Keccak-256, each `r ‖ s ‖ v`
//! (<https://github.com/Dstack-TEE/dstack>, `guest-agent/src/rpc_service.rs`
//! `get_key` and `kms/src/crypto.rs` `derive_k256_key`):
//!
//! 1. the app key signs `"{purpose}:{hex(compressed derived key)}"`;
//! 2. the KMS root signs `"dstack-kms-issued:" ‖ app_id ‖ compressed app key`.
//!
//! Phala's gateway releases one 32-byte scalar per role and publishes its
//! secp256k1 public key as `kms_public_key`, the key link 1 names.

use std::sync::OnceLock;

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde::Deserialize;
use sha3::{Digest as _, Keccak256};

use crate::phala_verify::error::PhalaError;
use crate::strict_json::parse_unique_json;

const PUBLISHED: &[u8] = include_bytes!("../../references/phala/kms-2026-12-15.json");
const KMS_ISSUED: &[u8] = b"dstack-kms-issued:";
const SECP256K1_PREFIX: &str = "secp256k1";

/// One published KMS root.
#[derive(Clone, Debug)]
pub struct KmsRoot {
    k256: VerifyingKey,
    ca_pubkey: Vec<u8>,
}

#[derive(Deserialize)]
struct Document {
    items: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    slug: String,
    k256_pubkey: String,
    ca_pubkey: String,
}

/// One `key_custody.keys[]` entry of a gateway report.
#[derive(Clone, Debug, Deserialize)]
pub struct CustodyKey {
    pub role: String,
    pub purpose: String,
    pub algo: String,
    pub public_key: String,
    pub kms_public_key: String,
    pub signature_chain: Vec<String>,
}

/// The compiled roots, parsed once.
///
/// # Errors
///
/// Returns [`PhalaError::Reference`] when the compiled file does not parse.
pub fn published() -> Result<&'static [KmsRoot], PhalaError> {
    static PARSED: OnceLock<Result<Vec<KmsRoot>, String>> = OnceLock::new();
    PARSED
        .get_or_init(|| parse(PUBLISHED))
        .as_deref()
        .map_err(|error| PhalaError::Reference(format!("Phala KMS roots: {error}")))
}

fn parse(body: &[u8]) -> Result<Vec<KmsRoot>, String> {
    let document: Document = serde_json::from_slice(body).map_err(|error| error.to_string())?;
    document
        .items
        .into_iter()
        .map(|item| {
            let Item {
                slug,
                k256_pubkey,
                ca_pubkey,
            } = item;
            let k256 = hex::decode(&k256_pubkey)
                .ok()
                .and_then(|bytes| VerifyingKey::from_sec1_bytes(&bytes).ok())
                .ok_or_else(|| format!("{slug} k256 key is not a secp256k1 point"))?;
            let ca_pubkey =
                hex::decode(&ca_pubkey).map_err(|_| format!("{slug} CA key is not hex"))?;
            Ok(KmsRoot { k256, ca_pubkey })
        })
        .collect()
}

/// The published root a measured `key-provider` event names.
///
/// # Errors
///
/// Returns [`PhalaError::KeyProvider`] unless the payload is a `kms` provider
/// whose CA key is published.
pub fn root_of_key_provider(payload: &[u8]) -> Result<&'static KmsRoot, PhalaError> {
    #[derive(Deserialize)]
    struct KeyProvider {
        name: String,
        id: String,
    }
    let provider: KeyProvider = parse_unique_json(payload)
        .ok()
        .and_then(|value| serde_json::from_value(value).ok())
        .ok_or(PhalaError::KeyProvider)?;
    let ca_pubkey = hex::decode(&provider.id).map_err(|_| PhalaError::KeyProvider)?;
    if provider.name != "kms" {
        return Err(PhalaError::KeyProvider);
    }
    published()?
        .iter()
        .find(|root| root.ca_pubkey == ca_pubkey)
        .ok_or(PhalaError::KeyProvider)
}

/// Verify that `key`'s chain leads from `root` through `app_id`'s KMS-issued
/// app key to `kms_public_key`, and for a secp256k1 role that the published
/// key is that same point.
///
/// # Errors
///
/// Returns [`PhalaError::KmsChain`] naming the role when any link fails.
pub fn verify_custody(
    key: &CustodyKey,
    app_id: &[u8; 20],
    root: &KmsRoot,
) -> Result<(), PhalaError> {
    let failed = || PhalaError::KmsChain(key.role.clone());
    let derived = hex::decode(&key.kms_public_key)
        .ok()
        .and_then(|bytes| VerifyingKey::from_sec1_bytes(&bytes).ok())
        .ok_or_else(failed)?;
    let [app_link, root_link] = key.signature_chain.as_slice() else {
        return Err(failed());
    };
    let derived_hex = hex::encode(derived.to_encoded_point(true).as_bytes());
    let app = recover(
        format!("{}:{derived_hex}", key.purpose).as_bytes(),
        app_link,
    )
    .ok_or_else(failed)?;
    let issued = [KMS_ISSUED, app_id, app.to_encoded_point(true).as_bytes()].concat();
    let issuer = recover(&issued, root_link).ok_or_else(failed)?;
    if issuer != root.k256 {
        return Err(failed());
    }
    if key.algo.starts_with(SECP256K1_PREFIX) {
        let published = hex::decode(&key.public_key).map_err(|_| failed())?;
        if published != derived.to_encoded_point(false).as_bytes() {
            return Err(failed());
        }
    }
    Ok(())
}

fn recover(message: &[u8], signature_hex: &str) -> Option<VerifyingKey> {
    let bytes = hex::decode(signature_hex).ok()?;
    let [signature @ .., recovery] = bytes.as_slice() else {
        return None;
    };
    let signature = Signature::from_slice(signature).ok()?;
    let recovery = RecoveryId::from_byte(*recovery)?;
    let digest = Keccak256::digest(message);
    VerifyingKey::recover_from_prehash(&digest, &signature, recovery).ok()
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test values fail the test")]
mod tests {
    use super::*;
    use sha2::Sha256;

    const PUBLISHED_SHA256: &str =
        "ba2b270ac99f6e711bc972943353243718a0221d46a5c2a1295859a37568cdf2";

    #[test]
    fn compiled_file_is_the_published_payload() {
        assert_eq!(hex::encode(Sha256::digest(PUBLISHED)), PUBLISHED_SHA256);
        assert_eq!(published().unwrap().len(), 4);
    }

    #[test]
    fn a_local_or_unpublished_key_provider_is_rejected() {
        let base = &published().unwrap()[2];
        let id = hex::encode(&base.ca_pubkey);
        let kms = format!(r#"{{"name":"kms","id":"{id}"}}"#);
        assert_eq!(
            root_of_key_provider(kms.as_bytes()).unwrap().k256,
            base.k256
        );
        let local = format!(r#"{{"name":"local","id":"{id}"}}"#);
        assert_eq!(
            root_of_key_provider(local.as_bytes()).unwrap_err(),
            PhalaError::KeyProvider
        );
        let unknown = r#"{"name":"kms","id":"00"}"#;
        assert!(root_of_key_provider(unknown.as_bytes()).is_err());
    }
}
