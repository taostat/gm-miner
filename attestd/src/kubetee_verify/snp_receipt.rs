//! Public SNP appraisal replay inputs retained by an attested connection.
//!
//! This is not a certificate of permanent machine custody, revocation status,
//! reference freshness, backend policy, or exclusive replica placement. Offline
//! replay repeats the original computations under a buyer's trusted clock and
//! bounded collateral records. It cannot establish that the platform remains
//! unrevoked later, nor replace a fresh registry-head/publisher-history witness.

use chrono::{DateTime, Utc};
use serde_json::Value;

#[derive(Clone, Debug)]
pub struct CrlReplay {
    pub generation: String,
    pub source: String,
    pub der: Vec<u8>,
    pub last_update: DateTime<Utc>,
    pub next_update: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct ReferenceReplay {
    pub version: u64,
    pub original_document: Vec<u8>,
    pub canonical_document: Vec<u8>,
    pub canonical_sha256: [u8; 32],
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
}

/// A non-secret, self-contained input record for one already-admitted SNP
/// appraisal. Current v17 has no separate `revision`/`chain`/`not_after` value;
/// retaining `version` and canonical bytes does not invent either.
#[derive(Clone, Debug)]
pub struct AppraisalReplay {
    pub verified_at: DateTime<Utc>,
    pub raw_report: Vec<u8>,
    pub ark_der: Vec<u8>,
    pub ask_der: Vec<u8>,
    pub vcek_der: Vec<u8>,
    pub chip_id: [u8; 64],
    pub crl: CrlReplay,
    pub reference: ReferenceReplay,
    pub initdata_toml: String,
    pub initdata_sha384: [u8; 48],
    pub caller_nonce: String,
    pub keyset: Value,
    pub keyset_digest: String,
    pub report_data_statement: String,
    pub tls_leaf_der: Vec<u8>,
}
