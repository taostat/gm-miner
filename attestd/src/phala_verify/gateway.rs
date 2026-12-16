//! The gateway leg: `GET /v1/aci/attestation?nonce=<ours>` on `api.redpill.ai`.
//!
//! The quote's `report_data` is `SHA-256(statement) ‖ 0^32`, where the
//! statement is
//! `{"keyset_digest":"<digest>","nonce":"<our nonce>","purpose":"aci.report_data.v1"}`
//! and the digest is `sha256:` over the JCS of the served workload keyset.
//! The quote therefore attests the keyset for our nonce. The CVM must be the
//! pinned gateway app on Phala's Base KMS, running a compose its app contract
//! allows, and the keyset's TLS key for the host must be the connection's.

use dcap_qvl::QuoteCollateralV3;
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::jcs;
use crate::phala_verify::allow_list::require_allowed;
use crate::phala_verify::cvm;
use crate::phala_verify::event_log::{JsonEvent, MeasuredLog};
use crate::phala_verify::{
    hex_array, malformed, off_runtime, parse_json, rejected, ComposeAllowList, PhalaError,
    GATEWAY_APP, GATEWAY_HOST,
};

const PURPOSE: &str = "aci.report_data.v1";

/// How long a gateway result covers requests sent on its connection, in
/// seconds.
pub const GATEWAY_TTL: u64 = 300;

/// What a parsed gateway report is verified against: the nonce we sent, the
/// SHA-256 of the connection's TLS `SubjectPublicKeyInfo`, the Intel
/// collateral for [`GatewayReport::quote_hex`], and the time.
pub struct GatewayInputs<'a> {
    /// Fresh challenge sent on this connection.
    pub nonce: &'a [u8; 32],
    /// SHA-256 of the connection's peer certificate SPKI.
    pub connection_spki_sha256: [u8; 32],
    /// Intel collateral for the gateway quote.
    pub collateral: QuoteCollateralV3,
    /// Verification time in Unix seconds.
    pub now: u64,
}

/// A gateway keyset attested for our nonce on one TLS key. It covers
/// requests sent on a connection with that key from verification until
/// [`VerifiedGateway::valid_until`].
#[derive(Clone, Debug)]
pub struct VerifiedGateway {
    pub(super) receipt_keys: Vec<VerifyingKey>,
    connection_spki_sha256: [u8; 32],
    attested_at: u64,
    valid_until: u64,
    /// The keyset's own deadline, an upper bound on any receipt it signs.
    pub(super) keyset_not_after: u64,
}

impl VerifiedGateway {
    /// Exclusive deadline for sending requests under this result, in Unix
    /// seconds.
    #[must_use]
    pub fn valid_until(&self) -> u64 {
        self.valid_until
    }

    /// Whether `other` attests the same receipt keyset as this result.
    #[must_use]
    pub fn same_keyset(&self, other: &Self) -> bool {
        self.receipt_keys == other.receipt_keys && self.keyset_not_after == other.keyset_not_after
    }

    /// Check that a request sent at `sent_at` on a connection with
    /// `connection_spki_sha256` is covered. Call it before sending.
    ///
    /// # Errors
    ///
    /// Rejects another connection and a time outside the validity.
    pub fn check_request(
        &self,
        connection_spki_sha256: &[u8; 32],
        sent_at: u64,
    ) -> Result<(), PhalaError> {
        if *connection_spki_sha256 != self.connection_spki_sha256 {
            return Err(rejected("request connection is not the attested one"));
        }
        if !(self.attested_at..self.valid_until).contains(&sent_at) {
            return Err(rejected(
                "request sent outside the gateway result's validity",
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Report {
    attestation: Attestation,
}

#[derive(Deserialize)]
struct Attestation {
    workload_keyset: Value,
    evidence: Evidence,
}

#[derive(Deserialize)]
struct Evidence {
    quote: String,
    event_log: String,
}

#[derive(Deserialize)]
struct Keyset {
    not_after: u64,
    receipt_signing_keys: Vec<ReceiptKey>,
    tls_public_keys: Vec<TlsKey>,
}

#[derive(Deserialize)]
struct ReceiptKey {
    public_key: String,
}

#[derive(Deserialize)]
struct TlsKey {
    domain: String,
    spki_sha256: String,
}

/// A gateway ACI attestation response, parsed.
pub struct GatewayReport {
    keyset: Keyset,
    keyset_digest: String,
    quote: String,
    events: Vec<JsonEvent>,
}

impl GatewayReport {
    /// Parse an ACI attestation response body.
    ///
    /// # Errors
    ///
    /// Returns [`PhalaError::Malformed`] for a report that does not parse.
    pub fn parse(bytes: &[u8]) -> Result<Self, PhalaError> {
        let Report { attestation } = parse_json("gateway report", bytes)?;
        let keyset_digest = jcs::digest(&attestation.workload_keyset).map_err(malformed)?;
        let keyset = Keyset::deserialize(&attestation.workload_keyset)
            .map_err(|error| malformed(format_args!("gateway keyset: {error}")))?;
        let events = parse_json(
            "gateway event log",
            attestation.evidence.event_log.as_bytes(),
        )?;
        Ok(Self {
            keyset,
            keyset_digest,
            quote: attestation.evidence.quote,
            events,
        })
    }

    /// The gateway CVM's TDX quote, for fetching its collateral.
    #[must_use]
    pub fn quote_hex(&self) -> &str {
        &self.quote
    }

    /// Verify the report for `inputs`.
    ///
    /// # Errors
    ///
    /// Returns the first failing check as a [`PhalaError`].
    pub async fn verify(
        &self,
        inputs: GatewayInputs<'_>,
        allow_list: &dyn ComposeAllowList,
    ) -> Result<VerifiedGateway, PhalaError> {
        let GatewayInputs {
            nonce,
            connection_spki_sha256,
            collateral,
            now,
        } = inputs;
        let keyset = &self.keyset;
        let quote_hex = self.quote.clone();
        let quote = off_runtime(move || cvm::verify_quote(&quote_hex, collateral, now)).await?;
        if quote.td.report_data != report_data(&self.keyset_digest, nonce) {
            return Err(rejected(
                "gateway report_data does not bind the keyset and nonce",
            ));
        }
        let log = MeasuredLog::new(&self.events)?;
        let workload = cvm::check_workload(&quote.td, &log, std::slice::from_ref(&GATEWAY_APP))?;
        check_tls(keyset, &connection_spki_sha256)?;
        if keyset.not_after <= now {
            return Err(rejected("gateway keyset expired"));
        }
        let receipt_keys = receipt_keys(keyset)?;
        require_allowed(allow_list, workload.app, workload.compose_hash).await?;
        Ok(VerifiedGateway {
            receipt_keys,
            connection_spki_sha256,
            attested_at: now,
            valid_until: valid_until(now, keyset.not_after, quote.collateral_expires),
            keyset_not_after: keyset.not_after,
        })
    }
}

/// The end of a result attested at `now`: the TTL, cut short by the keyset or
/// the collateral that appraised it.
fn valid_until(now: u64, keyset_not_after: u64, collateral_expires: u64) -> u64 {
    now.saturating_add(GATEWAY_TTL)
        .min(keyset_not_after)
        .min(collateral_expires)
}

fn report_data(keyset_digest: &str, nonce: &[u8; 32]) -> [u8; 64] {
    let statement = format!(
        r#"{{"keyset_digest":"{keyset_digest}","nonce":"{}","purpose":"{PURPOSE}"}}"#,
        hex::encode(nonce)
    );
    let mut expected = [0_u8; 64];
    expected[..32].copy_from_slice(&Sha256::digest(statement.as_bytes()));
    expected
}

fn receipt_keys(keyset: &Keyset) -> Result<Vec<VerifyingKey>, PhalaError> {
    if keyset.receipt_signing_keys.is_empty() {
        return Err(rejected("gateway keyset has no receipt key"));
    }
    keyset
        .receipt_signing_keys
        .iter()
        .map(|key| {
            let bytes: [u8; 32] = hex_array("receipt public_key", &key.public_key)?;
            VerifyingKey::from_bytes(&bytes)
                .map_err(|_| malformed("receipt key is not an ed25519 point"))
        })
        .collect()
}

fn check_tls(keyset: &Keyset, connection: &[u8; 32]) -> Result<(), PhalaError> {
    let connection = hex::encode(connection);
    let attested = keyset
        .tls_public_keys
        .iter()
        .any(|key| key.domain == GATEWAY_HOST && key.spki_sha256.eq_ignore_ascii_case(&connection));
    if !attested {
        return Err(rejected("connection TLS key is not in the attested keyset"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receipt_key_that_is_not_an_ed25519_point_fails_closed() {
        let keyset = Keyset {
            not_after: 0,
            receipt_signing_keys: vec![ReceiptKey {
                public_key: "02".repeat(32),
            }],
            tls_public_keys: Vec::new(),
        };
        assert_eq!(
            receipt_keys(&keyset).err(),
            Some(malformed("receipt key is not an ed25519 point"))
        );
    }

    #[test]
    fn a_receipt_key_of_31_bytes_fails_closed() {
        let keyset = Keyset {
            not_after: 0,
            receipt_signing_keys: vec![ReceiptKey {
                public_key: "02".repeat(31),
            }],
            tls_public_keys: Vec::new(),
        };
        assert_eq!(
            receipt_keys(&keyset).err(),
            Some(malformed("receipt public_key is not 32 hex bytes"))
        );
    }

    #[test]
    fn the_keyset_or_collateral_cuts_the_ttl_short() {
        assert_eq!(valid_until(100, 1_000, 1_000), 100 + GATEWAY_TTL);
        assert_eq!(valid_until(100, 150, 1_000), 150);
        assert_eq!(valid_until(100, 1_000, 150), 150);
    }

    #[test]
    fn the_connection_key_must_be_listed_for_the_gateway_host() {
        let spki = [8; 32];
        let keyset = Keyset {
            not_after: 0,
            receipt_signing_keys: Vec::new(),
            tls_public_keys: vec![TlsKey {
                domain: "tee.redpill.ai".to_owned(),
                spki_sha256: hex::encode(spki),
            }],
        };
        assert_eq!(
            check_tls(&keyset, &spki).err(),
            Some(rejected("connection TLS key is not in the attested keyset"))
        );
    }

    #[test]
    fn a_keyset_without_a_receipt_key_fails_closed() {
        let keyset = Keyset {
            not_after: 0,
            receipt_signing_keys: Vec::new(),
            tls_public_keys: Vec::new(),
        };
        assert_eq!(
            receipt_keys(&keyset).err(),
            Some(rejected("gateway keyset has no receipt key"))
        );
    }
}
