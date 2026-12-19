//! Signed `KubeTEE` SNP release-measurement membership.
//!
//! What bounds how long a document admits anything:
//!
//! - its own `not_after`, when it has one, read against the wall clock on
//!   every admission. A host clock set back extends it; nothing here detects
//!   that. [`REQUIRE_NOT_AFTER_ENV`] refuses documents without one.
//! - [`DEFAULT_MAX_STALENESS`] since the last authenticated refresh, on the
//!   monotonic clock.
//! - a newer signed document. One that validates replaces the cached one.
//!   A signed withdrawal or expired document stops admissions and raises the
//!   high-water mark. A document for another schema, role, TEE or runtime
//!   class, one that has not started, or one whose signature does not
//!   verify changes nothing. Requiring a deadline still applies withdrawals
//!   from a newer signed document that omits it.
//! - the signed version and digest high-water mark. Production keeps it on
//!   disk by default, so process restarts cannot be served older signed
//!   documents. A pinned initial head also bounds first boot.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError, RwLock};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use sev::firmware::guest::GuestPolicy;
use sev::firmware::host::TcbVersion;
use sev::parser::ByteParser;
use sha2::Digest as _;
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio::time::Instant;
use tracing::warn;

use crate::attested_pool::{system_clock, Approval, Clock};
use crate::kubetee_verify::evidence_snp::SnpMeasurements;
use crate::near_verify::lease::{
    Client as LeaseClient, Denylist, KUBETEE_KIND as KUBETEE_LEASE_KIND,
};
use crate::upstream_proxy::blocking;

/// The authenticated `KubeTEE` release-measurement document.
pub const DOCUMENT_URL: &str = "https://kubetee.ai/.well-known/tee-measurements.json";
/// HTTPS-only test/operator override for the document location, not for trust.
pub const DOCUMENT_URL_ENV: &str = "KUBETEE_TEE_MEASUREMENTS_URL";
const PUBLIC_SIGNING_KEY: &str = "FekS2fBdTq91Xe6IIUoGWot_ig7uybpX9vhO5WN_1Wc";
const MAX_DOCUMENT_BYTES: usize = 2 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
/// The longest the cached document admits anything after the last refresh
/// that fetched and authenticated the published document. It equals the
/// lifetime of an attested connection, so a withdrawal the proxy cannot fetch
/// takes effect no later than a re-attestation would, and it rides out nine
/// consecutive failed refreshes.
pub const DEFAULT_MAX_STALENESS: Duration = Duration::from_secs(10 * 60);
/// Operator override of [`DEFAULT_MAX_STALENESS`], in whole seconds. It can
/// only shorten the bound, and not below one refresh interval.
pub const MAX_STALENESS_ENV: &str = "KUBETEE_TEE_MEASUREMENTS_MAX_STALENESS_SECONDS";
/// Override for the persisted signed-document high-water mark directory. An
/// unset value uses the production state directory.
pub const STATE_DIR_ENV: &str = "KUBETEE_TEE_MEASUREMENTS_STATE_DIR";
/// Default directory for the signed-document high-water mark.
pub const DEFAULT_STATE_DIRECTORY: &str = "/var/lib/gm-miner/kubetee";
/// The high-water mark file inside [`STATE_DIR_ENV`]: version and SHA-256.
pub const STATE_FILE: &str = "tee-measurements-version";
/// `true` refuses every document without a `not_after`. Default `false`.
pub const REQUIRE_NOT_AFTER_ENV: &str = "KUBETEE_TEE_MEASUREMENTS_REQUIRE_NOT_AFTER";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ReferenceMeasurement {
    pub(crate) measurement: [u8; 48],
    pub(crate) host_data: [u8; 32],
}

const fn hex_nibble(byte: u8) -> u8 {
    let nibble = match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    };
    assert!(
        byte.is_ascii_hexdigit(),
        "invalid hexadecimal digit in compiled reference"
    );
    nibble
}

const fn decode_const_hex<const N: usize>(value: &str) -> [u8; N] {
    let bytes = value.as_bytes();
    assert!(
        bytes.len() == N * 2,
        "compiled reference has the wrong hexadecimal length"
    );
    let mut decoded = [0; N];
    let mut index = 0;
    while index < N {
        decoded[index] = (hex_nibble(bytes[index * 2]) << 4) | hex_nibble(bytes[index * 2 + 1]);
        index += 1;
    }
    decoded
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SignedHead {
    version: u64,
    digest: Option<[u8; 32]>,
}

#[derive(Clone)]
struct AdmissionPolicy {
    document_keys: Vec<VerifyingKey>,
    floor: Option<SignedHead>,
    releases: std::collections::BTreeSet<ReferenceMeasurement>,
    root_expires: Option<u64>,
}

impl AdmissionPolicy {
    fn check_document(
        &self,
        document: &AuthenticatedDocument,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        ensure!(
            self.document_keys
                .iter()
                .any(|key| key.as_bytes() == &document.signing_key),
            "KubeTEE measurement document key is not in the active root"
        );
        if let Some(floor) = self.floor {
            check_signed_head(
                floor,
                SignedHead {
                    version: document.version,
                    digest: Some(document.canonical_sha256),
                },
            )?;
        }
        if let Some(expires) = self.root_expires {
            ensure!(
                u64::try_from(now.timestamp()).is_ok_and(|at| at < expires),
                "KubeTEE root has expired"
            );
        }
        Ok(())
    }
}

/// The live, supplier-signed document head pinned for initial boot.
/// Later documents may advance this version and replace its digest.
const INITIAL_SIGNED_HEAD: SignedHead = SignedHead {
    version: 166,
    digest: Some(decode_const_hex(
        "f20c22084ae4097cacbc8f8e5292249eb543af076f382e1df219f4e58c7ac887",
    )),
};

const APPROVED_MEASUREMENT: [u8; 48] = decode_const_hex(
    "364450991cf112515a0a77883e46daa33bfa28b19a1af6398bc7288981abea80a37ca4fd2052f1519cfec0c5ef5f65e6",
);

/// Compiled releases used until the first signed root.
pub(crate) const GM_APPROVED_RELEASES: [ReferenceMeasurement; 3] = [
    ReferenceMeasurement {
        measurement: APPROVED_MEASUREMENT,
        host_data: decode_const_hex(
            "a42e97edff3da5fbb09d706d7e9ab5c4b70b35f23d6342c6688880fd41e09798",
        ),
    },
    ReferenceMeasurement {
        measurement: APPROVED_MEASUREMENT,
        host_data: decode_const_hex(
            "45d7db21d7972ad8354903ffbb3791759e391ba4883304babc86c091a61ef62d",
        ),
    },
    ReferenceMeasurement {
        measurement: APPROVED_MEASUREMENT,
        host_data: decode_const_hex(
            "23fa0590c60489c6709de7c6a03890f58cefc954c2a2e0d93a0bdab718288e73",
        ),
    },
];

/// The exact authenticated snapshot that admitted one release and machine.
/// Retaining original signed bytes supports offline replay without asserting
/// that a later processor revocation state is still current.
#[derive(Clone, Debug)]
pub struct ReferenceMatch {
    pub version: u64,
    pub document: Vec<u8>,
    pub canonical_sha256: [u8; 32],
    measurement: ReferenceMeasurement,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KubeteeLeaseScope {
    measurement: String,
    host_data: String,
}

impl ReferenceMatch {
    #[must_use]
    pub fn measurement(&self) -> &[u8; 48] {
        &self.measurement.measurement
    }

    #[must_use]
    pub fn host_data(&self) -> &[u8; 32] {
        &self.measurement.host_data
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SnpPolicy {
    debug_allowed: bool,
    migrate_ma_allowed: bool,
    smt_allowed: bool,
    guest_abi_major: u8,
    guest_abi_minor: u8,
    raw: u64,
}

#[derive(Clone, Debug)]
struct SnpTcbFloor {
    bootloader: u8,
    tee: u8,
    snp: u8,
    microcode: u8,
}

#[derive(Clone, Debug)]
struct MachineIdentities {
    active: std::collections::BTreeSet<[u8; 64]>,
    revoked: std::collections::BTreeSet<[u8; 64]>,
}

#[derive(Debug)]
pub(crate) struct AuthenticatedDocument {
    version: u64,
    not_before: chrono::DateTime<chrono::Utc>,
    not_after: Option<chrono::DateTime<chrono::Utc>>,
    canonical_sha256: [u8; 32],
    original: Vec<u8>,
    signing_key: [u8; 32],
    measurements: std::collections::BTreeMap<ReferenceMeasurement, chrono::DateTime<chrono::Utc>>,
    latest_measurement: Option<chrono::DateTime<chrono::Utc>>,
    approved: std::collections::BTreeSet<ReferenceMeasurement>,
    machine_identities: MachineIdentities,
    policy: SnpPolicy,
    tcb: SnpTcbFloor,
}

fn required_string<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value
        .as_str()
        .filter(|string| !string.is_empty())
        .with_context(|| format!("{name} is not a nonempty string"))
}

fn required_bool(value: &Value, name: &str) -> Result<bool> {
    value
        .as_bool()
        .with_context(|| format!("{name} is not a boolean"))
}

fn required_u8(value: &Value, name: &str) -> Result<u8> {
    let number = value
        .as_u64()
        .with_context(|| format!("{name} is not an unsigned integer"))?;
    u8::try_from(number).with_context(|| format!("{name} is outside the SNP byte range"))
}

fn parse_rfc3339(value: &Value, name: &str) -> Result<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(required_string(value, name)?)
        .with_context(|| format!("{name} is not RFC 3339"))
        .map(|instant| instant.with_timezone(&chrono::Utc))
}

fn kubetee_lease_value(pair: &ReferenceMeasurement) -> String {
    let identity = format!(
        "{}:{}",
        hex::encode(pair.measurement),
        hex::encode(pair.host_data)
    );
    hex::encode(sha2::Sha256::digest(identity.as_bytes()))
}

fn check_kubetee_denylist(denylist: &Denylist, value: &str) -> Result<()> {
    ensure!(
        !denylist.contains(&(KUBETEE_LEASE_KIND.to_owned(), value.to_owned())),
        "KubeTEE release pair is on the provider denylist"
    );
    Ok(())
}

fn verify_kubetee_lease_scope(
    scope: Value,
    requested_value: &str,
    expected: ReferenceMeasurement,
) -> Result<()> {
    let scope: KubeteeLeaseScope =
        serde_json::from_value(scope).context("decode KubeTEE release lease scope")?;
    let measurement_value = Value::String(scope.measurement);
    let host_data_value = Value::String(scope.host_data);
    let measurement = decode_hex::<48>(Some(&measurement_value), "lease measurement")?;
    let host_data = decode_hex::<32>(Some(&host_data_value), "lease host_data")?;
    ensure!(
        measurement == expected.measurement && host_data == expected.host_data,
        "KubeTEE release lease scope names another pair"
    );
    let pair = ReferenceMeasurement {
        measurement,
        host_data,
    };
    ensure!(
        kubetee_lease_value(&pair) == requested_value,
        "KubeTEE release lease value does not match its scope"
    );
    Ok(())
}

fn document_policy(document: &Value) -> Result<(SnpPolicy, SnpTcbFloor)> {
    let snp = document
        .get("snp")
        .context("KubeTEE measurement document has no snp object")?;
    let policy_node = crate::tee_root::exact_fields(
        snp.get("policy")
            .context("KubeTEE document has no snp.policy")?,
        &[
            "debug_allowed",
            "migrate_ma_allowed",
            "smt_allowed",
            "guest_abi_major",
            "guest_abi_minor",
            "guest_policy",
        ],
        "snp.policy",
    )?;
    let raw_policy = required_string(&policy_node["guest_policy"], "snp.policy.guest_policy")?;
    ensure!(
        raw_policy.len() == 18
            && raw_policy.starts_with("0x")
            && raw_policy[2..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "snp.policy.guest_policy must be 0x followed by 16 lowercase hex digits"
    );
    let policy = SnpPolicy {
        debug_allowed: required_bool(&policy_node["debug_allowed"], "snp.policy.debug_allowed")?,
        migrate_ma_allowed: required_bool(
            &policy_node["migrate_ma_allowed"],
            "snp.policy.migrate_ma_allowed",
        )?,
        smt_allowed: required_bool(&policy_node["smt_allowed"], "snp.policy.smt_allowed")?,
        guest_abi_major: required_u8(
            &policy_node["guest_abi_major"],
            "snp.policy.guest_abi_major",
        )?,
        guest_abi_minor: required_u8(
            &policy_node["guest_abi_minor"],
            "snp.policy.guest_abi_minor",
        )?,
        raw: u64::from_str_radix(&raw_policy[2..], 16).context("decode snp.policy.guest_policy")?,
    };
    let tcb_node = crate::tee_root::exact_fields(
        snp.get("tcb").context("KubeTEE document has no snp.tcb")?,
        &["bootloader", "tee", "snp", "microcode", "source"],
        "snp.tcb",
    )?;
    required_string(&tcb_node["source"], "snp.tcb.source")?;
    let tcb = SnpTcbFloor {
        bootloader: required_u8(&tcb_node["bootloader"], "snp.tcb.bootloader")?,
        tee: required_u8(&tcb_node["tee"], "snp.tcb.tee")?,
        snp: required_u8(&tcb_node["snp"], "snp.tcb.snp")?,
        microcode: required_u8(&tcb_node["microcode"], "snp.tcb.microcode")?,
    };
    Ok((policy, tcb))
}

fn document_machine_identities(document: &Value) -> Result<MachineIdentities> {
    let identity_value = document
        .get("attestation")
        .and_then(Value::as_object)
        .and_then(|attestation| attestation.get("machine_identity"))
        .context("KubeTEE document has no attestation.machine_identity")?;
    let identity = crate::tee_root::exact_fields(
        identity_value,
        &["schema", "policy", "active", "revoked", "capture"],
        "attestation.machine_identity",
    )?;
    let capture = crate::tee_root::exact_fields(
        &identity["capture"],
        &["captured_at", "report_sha256", "source"],
        "attestation.machine_identity.capture",
    )?;
    parse_rfc3339(
        &capture["captured_at"],
        "machine_identity.capture.captured_at",
    )?;
    ensure!(
        capture["source"].as_str() == Some("authenticated-snp-attestation-report"),
        "machine_identity capture source is not an authenticated SNP report"
    );
    let capture_digest = required_string(
        &capture["report_sha256"],
        "machine_identity.capture.report_sha256",
    )?;
    ensure!(
        capture_digest.len() == 71
            && capture_digest.starts_with("sha256:")
            && capture_digest[7..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "machine_identity capture report_sha256 is malformed"
    );
    ensure!(
        identity["schema"].as_str() == Some("kubetee.snp-instance-identities/1"),
        "unsupported machine_identity schema"
    );
    ensure!(
        identity["policy"].as_str() == Some("required"),
        "SNP machine identity policy is not required"
    );
    let mut active = std::collections::BTreeSet::new();
    let mut revoked = std::collections::BTreeSet::new();
    for (field, destination) in [("active", &mut active), ("revoked", &mut revoked)] {
        let entries = identity[field]
            .as_array()
            .with_context(|| format!("machine_identity.{field} is not an array"))?;
        for entry in entries {
            let entry = crate::tee_root::exact_fields(
                entry,
                &["type", "chip_id"],
                &format!("machine_identity.{field} entry"),
            )?;
            ensure!(
                entry["type"].as_str() == Some("amd-sev-snp-chip-id"),
                "machine_identity entry has the wrong type"
            );
            let chip = decode_hex::<64>(
                entry.get("chip_id"),
                &format!("machine_identity.{field}.chip_id"),
            )?;
            ensure!(
                destination.insert(chip),
                "machine_identity.{field} contains a duplicate chip ID"
            );
        }
    }
    // An empty active list is the signed withdrawal of every machine.
    ensure!(
        active.is_disjoint(&revoked),
        "a chip appears in both machine_identity.active and revoked"
    );
    Ok(MachineIdentities { active, revoked })
}

/// A document whose signature verified under the pinned key, before any
/// other check. Its version, when it names one, is therefore the signer's.
struct SignedDocument {
    version: Option<u64>,
    document: Value,
    canonical_sha256: [u8; 32],
    original: Vec<u8>,
    signing_key: [u8; 32],
}

impl SignedDocument {
    fn authenticate(bytes: &[u8], verifying_keys: &[VerifyingKey]) -> Result<Self> {
        validate_document_number_lexemes(bytes)?;
        let mut document = crate::strict_json::parse_unique_json(bytes)
            .context("parse KubeTEE measurement document as duplicate-free JSON")?;
        let (canonical, signing_key) = authenticated_canonical(&mut document, verifying_keys)?;
        Ok(Self {
            version: document
                .get("version")
                .and_then(Value::as_u64)
                .filter(|version| *version > 0),
            document,
            canonical_sha256: sha2::Sha256::digest(&canonical).into(),
            original: bytes.to_vec(),
            signing_key,
        })
    }
}

/// What a signed document that failed validation does to the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Effect {
    /// Another scope, a future start, or a missing required deadline
    /// without a withdrawal.
    Ignored,
    /// Expired or invalid content, or a withdrawal without a required deadline.
    Withdrawn,
}

struct Rejected {
    effect: Effect,
    error: anyhow::Error,
}

impl Rejected {
    fn ignored(error: anyhow::Error) -> Self {
        Self {
            effect: Effect::Ignored,
            error,
        }
    }

    fn withdrawn(error: anyhow::Error) -> Self {
        Self {
            effect: Effect::Withdrawn,
            error,
        }
    }
}

impl AuthenticatedDocument {
    pub(crate) fn parse_at(
        bytes: &[u8],
        verifying_key: &VerifyingKey,
        now: chrono::DateTime<chrono::Utc>,
        approved: &'static [ReferenceMeasurement],
    ) -> Result<Self> {
        let policy = AdmissionPolicy {
            document_keys: vec![*verifying_key],
            floor: None,
            releases: approved.iter().copied().collect(),
            root_expires: None,
        };
        let document = Self::validate(
            SignedDocument::authenticate(bytes, &policy.document_keys)?,
            now,
            &policy,
        )
        .map_err(|rejected| rejected.error)?;
        document.check_measurement_dates(now)?;
        Ok(document)
    }

    fn check_measurement_dates(&self, now: chrono::DateTime<chrono::Utc>) -> Result<()> {
        ensure!(
            self.latest_measurement.is_none_or(|at| at <= now),
            "KubeTEE release first-seen time is in the future"
        );
        Ok(())
    }

    /// Every check on a document whose signature already verified. A
    /// rejection says what it means for the document already in force.
    fn validate(
        signed: SignedDocument,
        now: chrono::DateTime<chrono::Utc>,
        policy: &AdmissionPolicy,
    ) -> Result<Self, Rejected> {
        let SignedDocument {
            document,
            canonical_sha256,
            original,
            signing_key,
            ..
        } = signed;
        // The pinned key may sign documents for other verifiers. Only one
        // that names this verifier's schema, role, TEE and runtime class
        // says anything about the document in force.
        for (field, expected) in [
            ("schema", "kubetee.tee-measurements/2"),
            ("role", "litellm"),
            ("tee", "snp"),
            ("runtime_class", "kata-qemu-snp-runtime-rs"),
        ] {
            if document.get(field).and_then(Value::as_str) != Some(expected) {
                return Err(Rejected::ignored(anyhow::anyhow!(
                    "KubeTEE measurement document {field} is not {expected}"
                )));
            }
        }
        let not_before = document
            .get("not_before")
            .context("KubeTEE measurement document has no not_before")
            .and_then(|not_before| parse_rfc3339(not_before, "KubeTEE document not_before"))
            .map_err(Rejected::withdrawn)?;
        // Published ahead of time: it says nothing until it starts.
        if not_before > now {
            return Err(Rejected::ignored(anyhow::anyhow!(
                "KubeTEE measurement document is not yet valid"
            )));
        }
        let validated = Self::content(
            &document,
            canonical_sha256,
            original,
            signing_key,
            not_before,
            policy,
        )
        .map_err(Rejected::withdrawn)?;
        policy
            .check_document(&validated, now)
            .map_err(Rejected::withdrawn)?;
        ensure_unexpired(validated.not_after, now).map_err(Rejected::withdrawn)?;
        Ok(validated)
    }

    /// The checks that do not depend on the clock or on local settings.
    fn content(
        document: &Value,
        canonical_sha256: [u8; 32],
        original: Vec<u8>,
        signing_key: [u8; 32],
        not_before: chrono::DateTime<chrono::Utc>,
        policy: &AdmissionPolicy,
    ) -> Result<Self> {
        ensure!(
            document.get("status").and_then(Value::as_str) == Some("active"),
            "KubeTEE measurement document status is not active"
        );
        let version = document
            .get("version")
            .and_then(Value::as_u64)
            .context("KubeTEE measurement document has no integer version")?;
        ensure!(
            version > 0,
            "KubeTEE measurement document version must be positive"
        );
        // not_after is optional in the schema. A present deadline is kept and
        // enforced at equality on every admission; a document without one is
        // bounded only by the cache's maximum staleness.
        let not_after = document
            .get("not_after")
            .map(|not_after| parse_rfc3339(not_after, "KubeTEE document not_after"))
            .transpose()?;
        let (snp_policy, tcb) = document_policy(document)?;
        let machine_identities = document_machine_identities(document)?;

        let entries = document
            .get("release_measurements")
            .and_then(Value::as_array)
            .context("KubeTEE release_measurements is not an array")?;
        // An empty release list is the signed withdrawal of every release.
        let mut measurements = std::collections::BTreeMap::new();
        for entry in entries {
            let image_ref = entry
                .get("image_ref")
                .and_then(Value::as_str)
                .context("release measurement has no image_ref")?;
            ensure!(
                !image_ref.is_empty(),
                "release measurement has an empty image_ref"
            );
            let measured_at = parse_rfc3339(
                entry
                    .get("measured_at")
                    .context("release measurement has no measured_at")?,
                "release measurement measured_at",
            )?;
            ensure!(
                entry.get("pods").and_then(Value::as_array).is_some(),
                "release measurement has no pods array"
            );
            let pair = ReferenceMeasurement {
                measurement: decode_hex(entry.get("measurement"), "measurement")?,
                host_data: decode_hex(entry.get("host_data"), "host_data")?,
            };
            ensure!(
                measurements.insert(pair, measured_at).is_none(),
                "release_measurements contains a duplicate measurement/host_data pair"
            );
        }
        Ok(Self {
            version,
            not_before,
            not_after,
            canonical_sha256,
            original,
            signing_key,
            latest_measurement: measurements.values().max().copied(),
            measurements,
            approved: policy.releases.clone(),
            machine_identities,
            policy: snp_policy,
            tcb,
        })
    }

    #[cfg(test)]
    fn contains(&self, measurement: &[u8; 48], host_data: &[u8; 32]) -> bool {
        let key = ReferenceMeasurement {
            measurement: *measurement,
            host_data: *host_data,
        };
        !self.machine_identities.active.is_empty() && self.measurements.contains_key(&key)
    }

    pub(crate) fn appraise_snp(&self, candidate: &SnpMeasurements) -> Result<ReferenceMatch> {
        let admission = SnpAdmissionCandidate::from(candidate);
        let measurement = *self.admits(&admission)?;
        Ok(self.reference_match(&measurement))
    }

    fn appraise_snp_with_policy(
        &self,
        candidate: &SnpAdmissionCandidate,
        policy: &AdmissionPolicy,
        leased: bool,
    ) -> Result<ReferenceMatch> {
        let measurement = *self.admits_with_policy(candidate, policy, leased)?;
        Ok(self.reference_match(&measurement))
    }

    fn reference_match(&self, measurement: &ReferenceMeasurement) -> ReferenceMatch {
        ReferenceMatch {
            version: self.version,
            document: self.original.clone(),
            canonical_sha256: self.canonical_sha256,
            measurement: *measurement,
        }
    }

    /// Every admission condition this document sets for `candidate`: an
    /// active, unrevoked chip, a listed release pair, the exact guest policy
    /// and the TCB floor.
    fn admits(&self, candidate: &SnpAdmissionCandidate) -> Result<&ReferenceMeasurement> {
        let pair = self.admits_base(candidate)?;
        ensure!(
            self.approved.contains(pair),
            "SNP measurement and host_data are not in the compiled release set"
        );
        Ok(pair)
    }

    fn admits_with_policy(
        &self,
        candidate: &SnpAdmissionCandidate,
        policy: &AdmissionPolicy,
        leased: bool,
    ) -> Result<&ReferenceMeasurement> {
        let pair = candidate.pair();
        ensure!(
            policy.releases.contains(&pair) || (policy.root_expires.is_some() && leased),
            "SNP measurement and host_data are not in the active release set or lease"
        );
        if leased {
            ensure!(
                policy
                    .releases
                    .iter()
                    .any(|release| release.measurement == pair.measurement),
                "leased KubeTEE pair has an unlisted measurement"
            );
        }
        self.admits_base(candidate)
    }

    fn admits_base(&self, candidate: &SnpAdmissionCandidate) -> Result<&ReferenceMeasurement> {
        ensure!(
            !self.machine_identities.revoked.contains(&candidate.chip_id),
            "SNP chip is revoked in KubeTEE's signed machine-identity document"
        );
        ensure!(
            self.machine_identities.active.contains(&candidate.chip_id),
            "SNP chip is not active in KubeTEE's signed machine-identity document"
        );
        let pair = candidate.pair();
        let (listed, _) = self.measurements.get_key_value(&pair).context(
            "SNP measurement and host_data are not in KubeTEE's signed release allowlist",
        )?;
        let policy = &candidate.policy;
        for (field, actual, expected) in [
            (
                "debug_allowed",
                policy.debug_allowed(),
                self.policy.debug_allowed,
            ),
            (
                "migrate_ma_allowed",
                policy.migrate_ma_allowed(),
                self.policy.migrate_ma_allowed,
            ),
            ("smt_allowed", policy.smt_allowed(), self.policy.smt_allowed),
        ] {
            ensure!(
                actual == expected,
                "SNP policy {field} is {actual}, signed reference requires {expected}"
            );
        }
        ensure!(
            policy.abi_major() == u64::from(self.policy.guest_abi_major)
                && policy.abi_minor() == u64::from(self.policy.guest_abi_minor),
            "SNP guest ABI does not match the signed reference"
        );
        let raw = u64::from_le_bytes(
            policy
                .to_bytes()
                .context("encode authenticated SNP guest policy")?,
        );
        ensure!(
            raw == self.policy.raw && candidate.policy_raw == raw,
            "SNP raw guest_policy does not exactly match the signed reference"
        );
        for (tcb_name, tcb) in [
            ("current_tcb", &candidate.current_tcb),
            ("reported_tcb", &candidate.reported_tcb),
        ] {
            for (field, actual, minimum) in [
                ("bootloader", tcb.bootloader, self.tcb.bootloader),
                ("tee", Some(tcb.tee), self.tcb.tee),
                ("snp", Some(tcb.snp), self.tcb.snp),
                ("microcode", tcb.microcode, self.tcb.microcode),
            ] {
                let actual = actual.with_context(|| format!("SNP {tcb_name} has no {field}"))?;
                ensure!(
                    actual >= minimum,
                    "SNP {tcb_name}.{field} {actual} is below signed minimum {minimum}"
                );
            }
        }
        Ok(listed)
    }

    // A strict cache can ignore an absent deadline only when the new
    // document demonstrably preserves every existing admission. Guest
    // policy matches exactly, while each TCB component is a minimum.
    fn preserves_access_to(&self, current: &Self) -> bool {
        !self.machine_identities.active.is_empty()
            && !self.measurements.is_empty()
            && self
                .machine_identities
                .active
                .is_superset(&current.machine_identities.active)
            && current
                .measurements
                .keys()
                .all(|pair| self.measurements.contains_key(pair))
            && self.policy == current.policy
            && self.tcb.bootloader <= current.tcb.bootloader
            && self.tcb.tee <= current.tcb.tee
            && self.tcb.snp <= current.tcb.snp
            && self.tcb.microcode <= current.tcb.microcode
    }
}

fn ensure_unexpired(
    not_after: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<()> {
    ensure!(
        not_after.is_none_or(|deadline| now < deadline),
        "KubeTEE measurement document is expired"
    );
    Ok(())
}

/// Validate original signed JSON number lexemes before deserialization can
/// erase fraction/exponent spelling. Leading `+` is invalid JSON and is refused
/// by the subsequent duplicate-free parser. No f64 or lossy conversion is used.
fn validate_document_number_lexemes(bytes: &[u8]) -> Result<()> {
    const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
    let mut index = 0;
    let mut in_string = false;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            index += 1;
            continue;
        }
        if byte == b'-' {
            bail!("negative JSON numbers, including -0, are outside the document input class");
        }
        if byte.is_ascii_digit() {
            let start = index;
            index += 1;
            if byte == b'0' {
                ensure!(
                    !bytes.get(index).is_some_and(u8::is_ascii_digit),
                    "leading-zero JSON integers are outside the document input class"
                );
            }
            while bytes.get(index).is_some_and(u8::is_ascii_digit) {
                index += 1;
            }
            ensure!(
                !matches!(bytes.get(index), Some(b'.' | b'e' | b'E')),
                "fractional/exponent JSON numbers are outside the document input class"
            );
            let lexeme = std::str::from_utf8(&bytes[start..index])?;
            let number: u64 = lexeme
                .parse()
                .with_context(|| format!("JSON integer {lexeme} cannot be represented exactly"))?;
            ensure!(
                number <= MAX_SAFE_INTEGER,
                "JSON integer {lexeme} exceeds 9007199254740991"
            );
            continue;
        }
        index += 1;
    }
    Ok(())
}

fn authenticated_canonical(
    document: &mut Value,
    verifying_keys: &[VerifyingKey],
) -> Result<(Vec<u8>, [u8; 32])> {
    let signature = document
        .get("signature")
        .and_then(Value::as_object)
        .context("KubeTEE measurement document has no signature object")?;
    ensure!(
        signature.get("alg").and_then(Value::as_str) == Some("ed25519"),
        "KubeTEE measurement document signature algorithm is not ed25519"
    );
    ensure!(
        signature.get("canonicalization").and_then(Value::as_str)
            == Some("RFC8785-without-signature-member"),
        "KubeTEE measurement document has the wrong canonicalization"
    );
    let signature = signature
        .get("sig")
        .and_then(Value::as_str)
        .context("KubeTEE measurement document has no signature bytes")?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .context("decode KubeTEE measurement document signature")?;
    let signature = Signature::from_slice(&signature)
        .context("KubeTEE measurement document signature is not 64 bytes")?;
    document
        .as_object_mut()
        .context("KubeTEE measurement document is not an object")?
        .remove("signature");
    let canonical = canonicalize(document)?;
    for verifying_key in verifying_keys {
        if verifying_key.verify_strict(&canonical, &signature).is_ok() {
            return Ok((canonical, verifying_key.to_bytes()));
        }
    }
    bail!("KubeTEE measurement document signature does not verify")
}

fn decode_hex<const N: usize>(value: Option<&Value>, name: &str) -> Result<[u8; N]> {
    let value = value
        .and_then(Value::as_str)
        .with_context(|| format!("release measurement has no {name}"))?;
    ensure!(
        value.len() == N * 2
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "release measurement {name} must be {} hexadecimal characters",
        N * 2
    );
    let bytes = hex::decode(value).with_context(|| format!("decode release {name}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("release measurement {name} has the wrong length"))
}

// The signed document's stricter number grammar is checked on its original
// bytes by validate_document_number_lexemes before the shared JCS encoder.
fn canonicalize(value: &Value) -> Result<Vec<u8>> {
    crate::jcs::canonical(value)
        .map(String::into_bytes)
        .map_err(anyhow::Error::msg)
}

#[async_trait]
trait DocumentFetch: Send + Sync {
    async fn fetch(&self) -> Result<Vec<u8>>;
}

#[derive(Debug)]
struct HttpsDocumentFetch {
    client: reqwest::Client,
    url: reqwest::Url,
}

impl HttpsDocumentFetch {
    fn new(url: &str) -> Result<Self> {
        let url = reqwest::Url::parse(url).context("parse KubeTEE measurement document URL")?;
        ensure!(
            url.scheme() == "https" && url.host_str().is_some(),
            "KubeTEE measurement document URL must use HTTPS"
        );
        ensure!(
            url.username().is_empty() && url.password().is_none(),
            "KubeTEE measurement document URL must not contain credentials"
        );
        let client = Self::client_builder()
            .build()
            .context("build TLS 1.3 KubeTEE measurement document client")?;
        Ok(Self { client, url })
    }

    fn client_builder() -> reqwest::ClientBuilder {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .use_preconfigured_tls(tls)
            .connect_timeout(FETCH_TIMEOUT)
            .timeout(FETCH_TIMEOUT)
    }
}

#[async_trait]
impl DocumentFetch for HttpsDocumentFetch {
    async fn fetch(&self) -> Result<Vec<u8>> {
        let response = self
            .client
            .get(self.url.clone())
            .send()
            .await
            .with_context(|| {
                format!(
                    "fetch KubeTEE signed SNP measurement document from {} over TLS 1.3",
                    self.url
                )
            })?;
        super::read_collateral(response, "KubeTEE measurement document", MAX_DOCUMENT_BYTES).await
    }
}

pub(crate) fn pinned_verifying_key() -> Result<VerifyingKey> {
    let key = URL_SAFE_NO_PAD
        .decode(PUBLIC_SIGNING_KEY)
        .context("decode pinned KubeTEE measurement signing key")?;
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| anyhow::anyhow!("pinned KubeTEE measurement signing key is not 32 bytes"))?;
    VerifyingKey::from_bytes(&key).context("parse pinned KubeTEE measurement signing key")
}

/// The document in force and when a refresh last fetched and authenticated it.
struct Cached {
    document: AuthenticatedDocument,
    refreshed_at: Instant,
}

enum Head {
    /// No signed document has been seen.
    Empty,
    Admitting(Box<Cached>),
    /// A signed document at `version` superseded whatever was cached and then
    /// failed validation. Nothing is admitted until a valid document at that
    /// version or later arrives.
    Refused {
        version: u64,
        reason: String,
    },
}

impl Head {
    fn version(&self) -> Option<u64> {
        match self {
            Self::Empty => None,
            Self::Admitting(cached) => Some(cached.document.version),
            Self::Refused { version, .. } => Some(*version),
        }
    }
}

/// The highest applicable signed document head this host has accepted or
/// been told of. Production keeps it on disk by default.
struct HighWater {
    path: Option<PathBuf>,
    state: std::sync::Mutex<Watermark>,
}

struct Watermark {
    // Keep the digest even after a successful sync, including for withdrawals.
    known: Option<SignedHead>,
    pending: Option<SignedHead>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
enum HeadConflict {
    #[error("KubeTEE measurement version {candidate_version} is below the highest version {current_version}")]
    Rollback {
        candidate_version: u64,
        current_version: u64,
    },
    #[error("KubeTEE measurement version {version} has a conflicting signed digest")]
    Digest { version: u64 },
}

fn check_signed_head(current: SignedHead, candidate: SignedHead) -> Result<(), HeadConflict> {
    if candidate.version < current.version {
        return Err(HeadConflict::Rollback {
            candidate_version: candidate.version,
            current_version: current.version,
        });
    }
    if candidate.version == current.version
        && matches!((current.digest, candidate.digest), (Some(left), Some(right)) if left != right)
    {
        return Err(HeadConflict::Digest {
            version: candidate.version,
        });
    }
    Ok(())
}

fn combine_floor(compiled: Option<SignedHead>, root: SignedHead) -> Result<SignedHead> {
    let Some(compiled) = compiled else {
        return Ok(root);
    };
    if root.version > compiled.version {
        return Ok(root);
    }
    if root.version < compiled.version {
        return Ok(compiled);
    }
    ensure!(
        compiled.digest.is_none() || root.digest.is_none() || compiled.digest == root.digest,
        "KubeTEE root document floor conflicts with the compiled floor"
    );
    Ok(SignedHead {
        version: compiled.version,
        digest: compiled.digest.or(root.digest),
    })
}

const MAX_STATE_FILE_BYTES: u64 = 86;

impl HighWater {
    fn new(directory: Option<PathBuf>, bootstrap: Option<SignedHead>) -> Self {
        Self {
            path: directory.map(|directory| directory.join(STATE_FILE)),
            state: std::sync::Mutex::new(Watermark {
                known: bootstrap,
                pending: None,
            }),
        }
    }

    fn combine(left: Option<SignedHead>, right: Option<SignedHead>) -> Result<Option<SignedHead>> {
        match (left, right) {
            (None, None) => Ok(None),
            (Some(mark), None) | (None, Some(mark)) => Ok(Some(mark)),
            (Some(left), Some(right)) if left.version > right.version => Ok(Some(left)),
            (Some(left), Some(right)) if right.version > left.version => Ok(Some(right)),
            (Some(left), Some(right)) => {
                check_signed_head(left, right)?;
                Ok(Some(SignedHead {
                    version: left.version,
                    digest: left.digest.or(right.digest),
                }))
            }
        }
    }

    fn read(path: &Path) -> Result<Option<SignedHead>> {
        let corrupt = || {
            anyhow::anyhow!(
                "KubeTEE measurement version state {} is corrupt",
                path.display()
            )
        };
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("read KubeTEE measurement version state {}", path.display())
                })
            }
        };
        let mut bytes = Vec::new();
        file.take(MAX_STATE_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| {
                format!("read KubeTEE measurement version state {}", path.display())
            })?;
        if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
            return Err(corrupt());
        }
        let stored = std::str::from_utf8(&bytes).map_err(|_| corrupt())?;
        let record = stored.strip_suffix('\n').unwrap_or(stored);
        let (digits, digest) = record
            .split_once(' ')
            .map_or((record, None), |(version, digest)| (version, Some(digest)));
        if digits.is_empty()
            || digits.starts_with('0')
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(corrupt());
        }
        let version = digits.parse().map_err(|_| corrupt())?;
        let digest = if let Some(value) = digest {
            if value.len() != 64
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(corrupt());
            }
            let mut decoded = [0; 32];
            hex::decode_to_slice(value, &mut decoded).map_err(|_| corrupt())?;
            Some(decoded)
        } else {
            None
        };
        Ok(Some(SignedHead { version, digest }))
    }

    fn with_lock<T>(path: &Path, action: impl FnOnce() -> Result<T>) -> Result<T> {
        let filename = path
            .file_name()
            .context("KubeTEE measurement state path has no filename")?
            .to_string_lossy();
        let lock_path = path.with_file_name(format!("{filename}.lock"));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("open {STATE_DIR_ENV} lock file {}", lock_path.display()))?;
        let mut lock = fd_lock::RwLock::new(file);
        let _guard = lock
            .write()
            .with_context(|| format!("lock KubeTEE measurement state {}", lock_path.display()))?;
        action()
    }

    fn raise(&self, version: u64, digest: [u8; 32], floor: Option<SignedHead>) -> Result<()> {
        self.record(
            SignedHead {
                version,
                digest: Some(digest),
            },
            floor,
        )
    }

    /// Retry a pending write even if the next fetch returns no document.
    fn flush(&self) -> Result<()> {
        let pending = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending;
        if let Some(candidate) = pending {
            self.record(candidate, None)?;
        }
        Ok(())
    }

    /// Compare and persist under the same file lock. A storage error must
    /// retain an applicable signed update for retry, even if the read failed.
    fn record(&self, candidate: SignedHead, floor: Option<SignedHead>) -> Result<()> {
        // Compare with the latest saved head first, including when a stale
        // document has a different digest at the floor version.
        let check = |known: Option<SignedHead>| -> Result<(), HeadConflict> {
            for head in known.into_iter().chain(floor) {
                check_signed_head(head, candidate)?;
            }
            Ok(())
        };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(path) = self.path.as_deref() else {
            check(state.known)?;
            state.known = Some(candidate);
            return Ok(());
        };
        let result = Self::with_lock(path, || {
            let stored = Self::read(path)?;
            state.known = Self::combine(state.known, stored)?;
            check(state.known)?;
            if stored != Some(candidate) {
                Self::write(path, candidate)?;
            }
            // A prior rename can be visible even when syncing its directory
            // failed. This applies to retries and to a newly started process.
            let directory = path.parent().context("missing KubeTEE state directory")?;
            std::fs::File::open(directory)
                .and_then(|dir| dir.sync_all())
                .with_context(|| format!("sync KubeTEE state directory {}", directory.display()))?;
            state.known = Some(candidate);
            Ok(())
        });
        state.pending = match &result {
            Err(error) if !error.is::<HeadConflict>() && check(state.known).is_ok() => {
                Some(candidate)
            }
            _ => None,
        };
        result
    }

    fn write(path: &Path, head: SignedHead) -> Result<()> {
        static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);
        let digest = head
            .digest
            .context("KubeTEE measurement state has no signed digest")?;
        let filename = path
            .file_name()
            .context("KubeTEE measurement state path has no filename")?
            .to_string_lossy();
        let (temporary_path, mut file) = loop {
            let sequence = NEXT_TEMPORARY.fetch_add(1, AtomicOrdering::Relaxed);
            let temporary_path = path.with_file_name(format!(
                ".{filename}.{}.{}.tmp",
                std::process::id(),
                sequence
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary_path)
            {
                Ok(file) => break (temporary_path, file),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "persist KubeTEE measurement version {} to {}",
                            head.version,
                            path.display()
                        )
                    })
                }
            }
        };
        let write = (|| -> std::io::Result<()> {
            writeln!(file, "{} {}", head.version, hex::encode(digest))?;
            file.sync_all()?;
            std::fs::rename(&temporary_path, path)
        })();
        if write.is_err() {
            let _ = std::fs::remove_file(&temporary_path);
        }
        write.with_context(|| {
            format!(
                "persist KubeTEE measurement version {} to {}",
                head.version,
                path.display()
            )
        })
    }
}

/// Operator settings of the document cache.
struct Settings {
    max_staleness: Duration,
    require_not_after: bool,
    state_dir: Option<PathBuf>,
    bootstrap_head: Option<SignedHead>,
    approved_releases: &'static [ReferenceMeasurement],
    compiled_floor: Option<SignedHead>,
    roots: Option<Arc<crate::tee_root::Reader>>,
    leases: Option<Arc<LeaseClient>>,
}

#[cfg(test)]
impl Default for Settings {
    fn default() -> Self {
        Self {
            max_staleness: DEFAULT_MAX_STALENESS,
            require_not_after: false,
            state_dir: None,
            bootstrap_head: None,
            approved_releases: &GM_APPROVED_RELEASES,
            compiled_floor: None,
            roots: None,
            leases: None,
        }
    }
}

struct ReferenceInner {
    document: RwLock<Head>,
    refresh: Arc<Mutex<()>>,
    refresh_generation: AtomicU64,
    fetcher: Arc<dyn DocumentFetch>,
    verifying_key: VerifyingKey,
    max_staleness: Duration,
    require_not_after: bool,
    approved_releases: &'static [ReferenceMeasurement],
    high_water: HighWater,
    clock: Clock,
    compiled_floor: Option<SignedHead>,
    roots: Option<Arc<crate::tee_root::Reader>>,
    leases: Option<Arc<LeaseClient>>,
    lease_expiries: StdMutex<BTreeMap<ReferenceMeasurement, (Instant, u64)>>,
}

impl ReferenceInner {
    async fn load_denylist(&self) -> Result<Arc<Denylist>> {
        if let Some(client) = &self.leases {
            return client.denylist().await;
        }
        #[cfg(test)]
        {
            Ok(Arc::new(Denylist::new()))
        }
        #[cfg(not(test))]
        {
            bail!("KubeTEE denylist client is unavailable")
        }
    }

    fn cached_denylist(&self) -> Result<Arc<Denylist>> {
        if let Some(client) = &self.leases {
            return client.cached_denylist();
        }
        #[cfg(test)]
        {
            Ok(Arc::new(Denylist::new()))
        }
        #[cfg(not(test))]
        {
            bail!("KubeTEE denylist client is unavailable")
        }
    }

    /// Run `admit` on the cached document, but only while that document is
    /// fresh: inside its own `not_after` and within `max_staleness` of the
    /// last authenticated refresh. Reads the cache only; no network.
    #[cfg(test)]
    fn with_fresh<T>(&self, admit: impl FnOnce(&AuthenticatedDocument) -> Result<T>) -> Result<T> {
        self.with_fresh_policy((self.clock)(), |document, _| admit(document))
    }

    fn with_fresh_policy<T>(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        admit: impl FnOnce(&AuthenticatedDocument, &AdmissionPolicy) -> Result<T>,
    ) -> Result<T> {
        let policy = self.admission_policy_at(now)?;
        let head = self.document.read().unwrap_or_else(PoisonError::into_inner);
        let cached = match &*head {
            Head::Empty => bail!("KubeTEE has no authenticated SNP reference document"),
            Head::Refused { version, reason } => bail!(
                "KubeTEE signed measurement document version {version} is in force and is not valid: {reason}"
            ),
            Head::Admitting(cached) => cached,
        };
        ensure!(
            cached.refreshed_at.elapsed() < self.max_staleness,
            "KubeTEE measurement document was last refreshed more than {} seconds ago",
            self.max_staleness.as_secs()
        );
        ensure_unexpired(cached.document.not_after, now)?;
        ensure!(
            cached.document.not_before <= now,
            "KubeTEE measurement document is not yet valid"
        );
        cached.document.check_measurement_dates(now)?;
        policy.check_document(&cached.document, now)?;
        admit(&cached.document, &policy)
    }

    fn admission_policy_at(&self, now: chrono::DateTime<chrono::Utc>) -> Result<AdmissionPolicy> {
        let now_seconds = u64::try_from(now.timestamp()).context("negative root clock")?;
        if let Some(root) = &self.roots {
            if let Some(block) = root.kubetee_block_at(now_seconds)? {
                let document_keys = block
                    .document_keys
                    .iter()
                    .filter_map(|key| VerifyingKey::from_bytes(key).ok())
                    .collect::<Vec<_>>();
                ensure!(
                    !document_keys.is_empty(),
                    "KubeTEE root has no usable document key"
                );
                let releases = block
                    .releases
                    .iter()
                    .map(|pair| ReferenceMeasurement {
                        measurement: pair.measurement,
                        host_data: pair.host_data,
                    })
                    .collect();
                let root_floor = SignedHead {
                    version: block.document_floor.version,
                    digest: Some(block.document_floor.sha256),
                };
                return Ok(AdmissionPolicy {
                    document_keys,
                    floor: Some(combine_floor(self.compiled_floor, root_floor)?),
                    releases,
                    root_expires: block.root_expires,
                });
            }
        }
        Ok(AdmissionPolicy {
            document_keys: vec![self.verifying_key],
            floor: self.compiled_floor,
            releases: self.approved_releases.iter().copied().collect(),
            root_expires: None,
        })
    }

    fn authorize_candidate(
        document: &AuthenticatedDocument,
        policy: &AdmissionPolicy,
        candidate: &SnpAdmissionCandidate,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        policy.check_document(document, now)?;
        ensure!(
            policy
                .releases
                .iter()
                .any(|release| release.measurement == candidate.measurement),
            "SNP measurement is not in the active release set"
        );
        document.admits_base(candidate)?;
        Ok(())
    }

    fn admit_candidate(
        &self,
        document: &AuthenticatedDocument,
        policy: &AdmissionPolicy,
        candidate: &SnpAdmissionCandidate,
    ) -> Result<()> {
        let pair = candidate.pair();
        let leased = self.lease_active(&pair);
        document
            .admits_with_policy(candidate, policy, leased)
            .map(|_| ())
    }

    fn lease_active(&self, pair: &ReferenceMeasurement) -> bool {
        let Some(client) = &self.leases else {
            return false;
        };
        let Ok(now) = u64::try_from((self.clock)().timestamp()) else {
            return false;
        };
        self.lease_expiries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(pair)
            .is_some_and(|(until, expires)| Instant::now() < *until && now < *expires)
            && client.within_window(KUBETEE_LEASE_KIND, &kubetee_lease_value(pair), now)
    }

    fn validate(
        &self,
        signed: SignedDocument,
        policy: &AdmissionPolicy,
    ) -> Result<AuthenticatedDocument, Rejected> {
        let now = (self.clock)();
        let document = AuthenticatedDocument::validate(signed, now, policy)?;
        if self.require_not_after && document.not_after.is_none() {
            let current = self.document.read().unwrap_or_else(PoisonError::into_inner);
            // Without the old document (including after restart), a digest
            // alone cannot rule out partial withdrawals. Equal versions must
            // reach the persisted digest check even if membership is unchanged.
            let preserves = matches!(&*current, Head::Admitting(cached)
                if document.version > cached.document.version
                    && document.preserves_access_to(&cached.document));
            let error = anyhow::anyhow!(
                "KubeTEE measurement document has no not_after and {REQUIRE_NOT_AFTER_ENV} is set"
            );
            return Err(if preserves {
                Rejected::ignored(error)
            } else {
                Rejected::withdrawn(error)
            });
        }
        Ok(document)
    }
}

/// The last authenticated document, with all network refreshes flown through
/// one lock. There is deliberately no unsigned or verification-disable path.
#[derive(Clone)]
pub struct ReferenceCache {
    inner: Arc<ReferenceInner>,
}

/// Fixed-width SNP appraisal inputs needed to recheck a pooled connection.
#[derive(Clone, Copy, Debug)]
struct SnpAdmissionCandidate {
    chip_id: [u8; 64],
    measurement: [u8; 48],
    host_data: [u8; 32],
    policy: GuestPolicy,
    policy_raw: u64,
    current_tcb: TcbVersion,
    reported_tcb: TcbVersion,
}

impl SnpAdmissionCandidate {
    fn pair(&self) -> ReferenceMeasurement {
        ReferenceMeasurement {
            measurement: self.measurement,
            host_data: self.host_data,
        }
    }
}

impl From<&SnpMeasurements> for SnpAdmissionCandidate {
    fn from(candidate: &SnpMeasurements) -> Self {
        Self {
            chip_id: candidate.chip_id,
            measurement: candidate.measurement,
            host_data: candidate.host_data,
            policy: candidate.report.policy,
            policy_raw: candidate.policy,
            current_tcb: candidate.current_tcb,
            reported_tcb: candidate.report.reported_tcb,
        }
    }
}

/// The standing admission of one attested SNP connection: it holds only
/// while the cached document is fresh and still admits the connection's
/// chip, release, guest policy and TCB.
pub(crate) struct SnpApproval {
    cache: ReferenceCache,
    candidate: SnpAdmissionCandidate,
}

impl std::fmt::Debug for SnpApproval {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SnpApproval")
            .field("chip_id", &hex::encode(self.candidate.chip_id))
            .finish_non_exhaustive()
    }
}

impl Approval for SnpApproval {
    fn holds(&self) -> bool {
        self.cache.admit_cached_snp(&self.candidate).is_ok()
    }
}

fn require_not_after_from(value: Option<&str>) -> Result<bool> {
    match value {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => bail!("{REQUIRE_NOT_AFTER_ENV} must be true or false"),
    }
}

fn state_dir_from(value: Option<&str>) -> Result<Option<PathBuf>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let directory = PathBuf::from(value);
    ensure!(
        directory.is_absolute(),
        "{STATE_DIR_ENV} must be an absolute path"
    );
    Ok(Some(directory))
}

fn production_state_dir(value: Option<&str>) -> Result<PathBuf> {
    Ok(state_dir_from(value)?.unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIRECTORY)))
}

fn env_value(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => bail!("{name} is not valid Unicode"),
    }
}

fn max_staleness_from(value: Option<&str>) -> Result<Duration> {
    let Some(value) = value else {
        return Ok(DEFAULT_MAX_STALENESS);
    };
    let seconds: u64 = value
        .parse()
        .with_context(|| format!("{MAX_STALENESS_ENV} is not a whole number of seconds"))?;
    let bound = Duration::from_secs(seconds);
    ensure!(
        (REFRESH_INTERVAL..=DEFAULT_MAX_STALENESS).contains(&bound),
        "{MAX_STALENESS_ENV} must be between {} and {} seconds",
        REFRESH_INTERVAL.as_secs(),
        DEFAULT_MAX_STALENESS.as_secs()
    );
    Ok(bound)
}

impl ReferenceCache {
    /// Build the production cache from the pinned signer and HTTPS document.
    /// The first refresh starts immediately when called in a Tokio runtime;
    /// first use also refreshes synchronously, so background startup is not a
    /// trust or availability dependency.
    ///
    /// # Errors
    /// Returns an error when the URL or staleness override is invalid or
    /// insecure, or when the TLS 1.3 client or pinned signing key cannot be
    /// constructed.
    pub fn production() -> Result<Self> {
        let url = env_value(DOCUMENT_URL_ENV)?.unwrap_or_else(|| DOCUMENT_URL.to_owned());
        let state_override = env_value(STATE_DIR_ENV)?;
        let state_dir = production_state_dir(state_override.as_deref())?;
        if state_override.is_none() {
            std::fs::create_dir_all(&state_dir).with_context(|| {
                format!(
                    "create default KubeTEE state directory {}",
                    state_dir.display()
                )
            })?;
        }
        let roots = crate::tee_root::Reader::production("kubetee", &state_dir)?;
        let leases = Arc::new(LeaseClient::for_network("kubetee")?);
        let settings = Settings {
            max_staleness: max_staleness_from(env_value(MAX_STALENESS_ENV)?.as_deref())?,
            require_not_after: require_not_after_from(
                env_value(REQUIRE_NOT_AFTER_ENV)?.as_deref(),
            )?,
            state_dir: Some(state_dir),
            bootstrap_head: Some(INITIAL_SIGNED_HEAD),
            approved_releases: &GM_APPROVED_RELEASES,
            compiled_floor: Some(INITIAL_SIGNED_HEAD),
            roots: Some(roots),
            leases: Some(leases),
        };
        let cache = Self::with_settings(
            Arc::new(HttpsDocumentFetch::new(&url)?),
            pinned_verifying_key()?,
            settings,
            system_clock(),
        );
        cache.spawn_refresh();
        Ok(cache)
    }

    #[cfg(test)]
    fn with_fetcher(fetcher: Arc<dyn DocumentFetch>, verifying_key: VerifyingKey) -> Self {
        Self::with_parts(
            fetcher,
            verifying_key,
            DEFAULT_MAX_STALENESS,
            system_clock(),
        )
    }

    #[cfg(test)]
    fn with_parts(
        fetcher: Arc<dyn DocumentFetch>,
        verifying_key: VerifyingKey,
        max_staleness: Duration,
        clock: Clock,
    ) -> Self {
        let settings = Settings {
            max_staleness,
            ..Settings::default()
        };
        Self::with_settings(fetcher, verifying_key, settings, clock)
    }

    fn with_settings(
        fetcher: Arc<dyn DocumentFetch>,
        verifying_key: VerifyingKey,
        settings: Settings,
        clock: Clock,
    ) -> Self {
        Self {
            inner: Arc::new(ReferenceInner {
                document: RwLock::new(Head::Empty),
                refresh: Arc::new(Mutex::new(())),
                refresh_generation: AtomicU64::new(0),
                fetcher,
                verifying_key,
                max_staleness: settings.max_staleness,
                require_not_after: settings.require_not_after,
                approved_releases: settings.approved_releases,
                high_water: HighWater::new(settings.state_dir, settings.bootstrap_head),
                clock,
                compiled_floor: settings.compiled_floor,
                roots: settings.roots,
                leases: settings.leases,
                lease_expiries: StdMutex::new(BTreeMap::new()),
            }),
        }
    }

    fn spawn_refresh(&self) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let inner = Arc::downgrade(&self.inner);
        runtime.spawn(async move {
            let mut interval = tokio::time::interval(REFRESH_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let Some(inner) = inner.upgrade() else {
                    break;
                };
                let max_staleness = inner.max_staleness.as_secs();
                let cache = ReferenceCache { inner };
                if let Err(error) = cache.refresh().await {
                    warn!(
                        error = %format!("{error:#}"),
                        max_staleness,
                        "KubeTEE measurement refresh failed; the cached document admits nothing once max_staleness seconds pass without a refresh"
                    );
                }
            }
        });
    }

    async fn refresh(&self) -> Result<()> {
        let refresh = Arc::clone(&self.inner.refresh).lock_owned().await;
        self.refresh_locked(refresh).await
    }

    async fn refresh_locked(&self, refresh: OwnedMutexGuard<()>) -> Result<()> {
        // Keep the refresh lock with each blocking job even if the request
        // that triggered the refresh is cancelled while the job runs.
        let cache = self.clone();
        let (refresh, flushed) =
            blocking(move || Ok((refresh, cache.inner.high_water.flush()))).await?;
        // Staleness counts from before the fetch.
        let refreshed_at = Instant::now();
        let fetched = match flushed {
            Err(error) => Err(error),
            Ok(()) => match &self.inner.roots {
                Some(roots) => match roots.kubetee_block().await {
                    Ok(_) => self.inner.fetcher.fetch().await,
                    Err(error) => Err(error),
                },
                None => self.inner.fetcher.fetch().await,
            },
        };
        self.apply_refresh(refresh, fetched, refreshed_at).await
    }

    async fn apply_refresh(
        &self,
        refresh: OwnedMutexGuard<()>,
        fetched: Result<Vec<u8>>,
        refreshed_at: Instant,
    ) -> Result<()> {
        let cache = self.clone();
        blocking(move || {
            // Authenticate, persist and publish in one job. There is no
            // cancellation point between writing the head and updating the cache.
            let _refresh = refresh;
            let result = fetched.and_then(|bytes| cache.adopt(&bytes, refreshed_at));
            cache
                .inner
                .refresh_generation
                .fetch_add(1, AtomicOrdering::Release);
            result
        })
        .await
    }

    /// Only authenticated, in-scope documents can change the stored head.
    /// A signed withdrawal or invalid update advances it just like a grant.
    fn adopt(&self, bytes: &[u8], refreshed_at: Instant) -> Result<()> {
        let inner = &self.inner;
        let policy = inner.admission_policy_at((inner.clock)())?;
        let signed = SignedDocument::authenticate(bytes, &policy.document_keys)?;
        let digest = signed.canonical_sha256;
        let version = signed.version;
        let candidate = match inner.validate(signed, &policy) {
            Err(rejected) if rejected.effect == Effect::Ignored => return Err(rejected.error),
            result => result.map_err(|rejected| rejected.error),
        };
        let version = version.context("KubeTEE measurement document has no positive version")?;

        // Suspend older approvals before doing blocking I/O. Only a
        // successful commit may publish a grant or extend its freshness.
        {
            let mut head = inner
                .document
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if head.version().is_some_and(|known| version > known) {
                *head = Head::Refused {
                    version,
                    reason: "pending signed document update".to_owned(),
                };
            }
        }
        let recorded = inner.high_water.raise(version, digest, policy.floor);
        let candidate = candidate.and_then(|document| {
            if recorded
                .as_ref()
                .is_err_and(anyhow::Error::is::<HeadConflict>)
            {
                return Ok(document);
            }
            let now = (inner.clock)();
            if let Some(client) = &inner.leases {
                // Record valid dates even when another release is future-dated.
                client.record_releases(
                    document
                        .measurements
                        .iter()
                        .map(|(pair, at)| (kubetee_lease_value(pair), *at)),
                    now,
                )?;
            } else {
                document.check_measurement_dates(now)?;
            }
            Ok(document)
        });
        let result = recorded.and(candidate);
        let mut head = inner
            .document
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        match result {
            Ok(document) => {
                *head = Head::Admitting(Box::new(Cached {
                    document,
                    refreshed_at,
                }));
                Ok(())
            }
            Err(error) => {
                // A stale fetch cannot invalidate the current approved head.
                // A peer advancing past our cache, equivocation, or a storage
                // failure must stop admission until we verify the head again.
                let conflict = error.downcast_ref::<HeadConflict>();
                if !matches!(conflict, Some(HeadConflict::Rollback { current_version, .. })
                    if head.version() == Some(*current_version))
                {
                    let refused = match conflict {
                        Some(HeadConflict::Rollback {
                            current_version, ..
                        }) => *current_version,
                        _ => version,
                    };
                    *head = Head::Refused {
                        version: refused.max(head.version().unwrap_or_default()),
                        reason: format!("{error:#}"),
                    };
                }
                Err(error)
            }
        }
    }

    #[cfg(test)]
    fn contains(&self, measurement: &[u8; 48], host_data: &[u8; 32]) -> bool {
        self.inner
            .with_fresh(|document| Ok(document.contains(measurement, host_data)))
            .unwrap_or(false)
    }

    /// Pair-only checks for synthetic cache fixtures.
    #[cfg(test)]
    async fn ensure_member(&self, measurement: &[u8; 48], host_data: &[u8; 32]) -> Result<()> {
        self.check_with_refresh(|| {
            ensure!(
                self.contains(measurement, host_data),
                "SNP measurement and host_data are not in KubeTEE's signed release allowlist"
            );
            Ok(())
        })
        .await
    }

    pub(super) async fn refresh_denylist(&self) -> Result<()> {
        self.inner.load_denylist().await.map(|_| ())
    }

    /// Check membership before fetching collateral. Only the final check
    /// copies the signed document into the receipt.
    pub(crate) async fn ensure_snp(&self, candidate: &SnpMeasurements) -> Result<()> {
        let candidate = SnpAdmissionCandidate::from(candidate);
        let denylist = self.inner.load_denylist().await?;
        let pair = candidate.pair();
        let value = kubetee_lease_value(&pair);
        check_kubetee_denylist(&denylist, &value)?;
        self.check_with_refresh(|| {
            self.inner
                .with_fresh_policy((self.inner.clock)(), |document, policy| {
                    ReferenceInner::authorize_candidate(
                        document,
                        policy,
                        &candidate,
                        (self.inner.clock)(),
                    )
                })
        })
        .await?;
        let policy = self.inner.admission_policy_at((self.inner.clock)())?;
        if !policy.releases.contains(&pair) {
            self.lease_kubetee_pair(&candidate, pair, &value).await?;
        }
        self.admit_cached_snp(&candidate)
    }

    async fn lease_kubetee_pair(
        &self,
        candidate: &SnpAdmissionCandidate,
        pair: ReferenceMeasurement,
        value: &str,
    ) -> Result<()> {
        let client = self
            .inner
            .leases
            .as_ref()
            .context("KubeTEE release lease client is unavailable")?;
        let now = (self.inner.clock)();
        self.inner.with_fresh_policy(now, |document, policy| {
            ensure!(
                policy.root_expires.is_some(),
                "KubeTEE leases require a verified root"
            );
            ReferenceInner::authorize_candidate(document, policy, candidate, now)
        })?;
        let first_seen = client.first_seen(KUBETEE_LEASE_KIND, value)?;
        let grant = client
            .lookup_identity(KUBETEE_LEASE_KIND, value, first_seen, || {
                (self.inner.clock)()
            })
            .await?
            .context("KubeTEE release pair has no current lease")?;
        verify_kubetee_lease_scope(grant.scope, value, pair)?;
        self.store_lease_deadline(pair, grant.until, grant.expires_at)
    }

    fn store_lease_deadline(
        &self,
        pair: ReferenceMeasurement,
        until: Instant,
        expires_at: u64,
    ) -> Result<()> {
        ensure!(
            Instant::now() < until && u64::try_from((self.inner.clock)().timestamp())? < expires_at,
            "KubeTEE release lease has expired"
        );
        self.inner
            .lease_expiries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(pair, (until, expires_at));
        Ok(())
    }

    fn admit_cached_snp(&self, candidate: &SnpAdmissionCandidate) -> Result<()> {
        let pair = candidate.pair();
        let value = kubetee_lease_value(&pair);
        let denylist = self.inner.cached_denylist()?;
        check_kubetee_denylist(&denylist, &value)?;
        self.inner
            .with_fresh_policy((self.inner.clock)(), |document, policy| {
                self.inner.admit_candidate(document, policy, candidate)
            })
    }

    async fn check_with_refresh(&self, check: impl Fn() -> Result<()>) -> Result<()> {
        if check().is_ok() {
            return Ok(());
        }
        let generation = self.inner.refresh_generation.load(AtomicOrdering::Acquire);
        let refresh = Arc::clone(&self.inner.refresh).lock_owned().await;
        if check().is_ok() {
            return Ok(());
        }
        if self.inner.refresh_generation.load(AtomicOrdering::Acquire) == generation {
            self.refresh_locked(refresh).await?;
        }
        check()
    }

    /// Use the current signed document at the final collateral appraisal time.
    pub(crate) fn appraise_at(
        &self,
        candidate: &SnpMeasurements,
        verified_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<ReferenceMatch> {
        let candidate = SnpAdmissionCandidate::from(candidate);
        let pair = candidate.pair();
        let value = kubetee_lease_value(&pair);
        let denylist = self.inner.cached_denylist()?;
        check_kubetee_denylist(&denylist, &value)?;
        self.inner
            .with_fresh_policy(verified_at, |document, policy| {
                document.appraise_snp_with_policy(
                    &candidate,
                    policy,
                    self.inner.lease_active(&pair),
                )
            })
    }

    /// The standing approval a pooled connection admitted for `candidate`
    /// carries, so each later use re-reads the cache.
    pub(crate) fn approval(&self, candidate: &SnpMeasurements) -> Arc<dyn Approval> {
        Arc::new(SnpApproval {
            cache: self.clone(),
            candidate: SnpAdmissionCandidate::from(candidate),
        })
    }
}

#[cfg(test)]
struct OfflineDocumentFetch;

#[cfg(test)]
#[async_trait]
impl DocumentFetch for OfflineDocumentFetch {
    async fn fetch(&self) -> Result<Vec<u8>> {
        bail!("synthetic reference admission has no live refresh transport")
    }
}

#[cfg(test)]
pub(crate) fn synthetic_signed_snapshot_for_test(
    mut document: Value,
) -> Result<(Vec<u8>, VerifyingKey)> {
    use ed25519_dalek::{Signer as _, SigningKey};
    let key = SigningKey::from_bytes(&[0x5a; 32]);
    let signature = key.sign(&canonicalize(&document)?);
    document["signature"] = serde_json::json!({
        "alg": "ed25519",
        "key_id": "synthetic-reference-test-key",
        "canonicalization": "RFC8785-without-signature-member",
        "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    Ok((serde_json::to_vec(&document)?, key.verifying_key()))
}

#[cfg(test)]
impl ReferenceCache {
    pub(super) async fn deny_after_refresh(&mut self, pair: &ReferenceMeasurement) -> Result<()> {
        let client = crate::near_verify::lease::tests::denying_after_refresh(
            "kubetee",
            kubetee_lease_value(pair),
        )
        .await;
        Arc::get_mut(&mut self.inner)
            .context("shared test cache")?
            .leases = Some(Arc::new(client));
        Ok(())
    }

    pub(crate) fn offline(clock: Clock) -> Result<Self> {
        Ok(Self::with_settings(
            Arc::new(OfflineDocumentFetch),
            pinned_verifying_key()?,
            Settings::default(),
            clock,
        ))
    }

    pub(crate) async fn from_signed_snapshot_for_test(
        bytes: &[u8],
        verifying_key: &VerifyingKey,
        clock: Clock,
    ) -> Result<Self> {
        Self::from_signed_snapshot_for_test_with_approved(
            bytes,
            verifying_key,
            clock,
            &GM_APPROVED_RELEASES,
        )
        .await
    }

    pub(crate) async fn from_signed_snapshot_for_test_with_approved(
        bytes: &[u8],
        verifying_key: &VerifyingKey,
        clock: Clock,
        approved_releases: &'static [ReferenceMeasurement],
    ) -> Result<Self> {
        let cache = Self::with_settings(
            Arc::new(OfflineDocumentFetch),
            *verifying_key,
            Settings {
                approved_releases,
                ..Settings::default()
            },
            clock,
        );
        cache.publish_for_test(bytes).await?;
        Ok(cache)
    }

    /// Apply a signed fixture through the same cache update as a fetched document.
    pub(crate) async fn publish_for_test(&self, bytes: &[u8]) -> Result<()> {
        let refresh = Arc::clone(&self.inner.refresh).lock_owned().await;
        self.apply_refresh(refresh, Ok(bytes.to_vec()), Instant::now())
            .await
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "test fixtures intentionally fail hard on malformed local values"
    )]
    type ValueMutation = Box<dyn Fn(&mut Value)>;
    type TcbMutation = fn(&mut sev::firmware::host::TcbVersion, u8);

    use std::collections::{BTreeSet, VecDeque};
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    struct QueueFetch {
        responses: Mutex<VecDeque<Result<Vec<u8>>>>,
        calls: AtomicUsize,
    }

    impl QueueFetch {
        fn new(responses: Vec<Result<Vec<u8>>>) -> Arc<Self> {
            Arc::new(Self {
                responses: Mutex::new(responses.into()),
                calls: AtomicUsize::new(0),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    async fn serve_http_response(listener: tokio::net::TcpListener, response: String) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0; 2048];
        let _ = socket.read(&mut request).await.unwrap();
        socket.write_all(response.as_bytes()).await.unwrap();
    }

    #[tokio::test]
    async fn a_partial_response_cannot_refresh_a_signed_document() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let body = String::from_utf8(state_document(9)).unwrap();
        let reply = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let task = tokio::spawn(serve_http_response(listener, reply));
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fetcher = HttpsDocumentFetch {
            client: HttpsDocumentFetch::client_builder()
                .https_only(false)
                .no_proxy()
                .build()
                .unwrap(),
            url: format!("http://{address}/document").parse().unwrap(),
        };
        let result = fetcher.fetch().await;
        task.await.unwrap();
        assert!(result.is_err_and(|error| format!("{error:#}").contains("206")));
    }

    #[tokio::test]
    async fn document_fetch_redirects_are_disabled() {
        let destination_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = destination_listener.local_addr().unwrap();
        let destination_task = tokio::spawn(serve_http_response(
            destination_listener,
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nredirected"
                .to_owned(),
        ));
        let source_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = source_listener.local_addr().unwrap();
        let source_response = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{destination}/next\r\nContent-Length: 9\r\nConnection: close\r\n\r\nunchanged"
        );
        let source_task = tokio::spawn(serve_http_response(source_listener, source_response));
        let _ = rustls::crypto::ring::default_provider().install_default();
        // Use the document client with local HTTP listeners for both origins.
        let client = HttpsDocumentFetch::client_builder()
            .https_only(false)
            .no_proxy()
            .build()
            .unwrap();

        let fetcher = HttpsDocumentFetch {
            client,
            url: format!("http://{source}/document").parse().unwrap(),
        };
        let result = fetcher.fetch().await;
        assert!(result.is_err(), "unexpected document response: {result:?}");
        let error = result.unwrap_err();
        assert!(format!("{error:#}").contains("302"), "{error:#}");
        source_task.await.unwrap();
        assert!(!destination_task.is_finished());
        destination_task.abort();
    }

    struct CoordinatedFetch {
        inner: QueueFetch,
        started: tokio::sync::Semaphore,
        release: tokio::sync::Semaphore,
    }

    #[async_trait::async_trait]
    impl DocumentFetch for CoordinatedFetch {
        async fn fetch(&self) -> Result<Vec<u8>> {
            let call = self.inner.calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                self.started.add_permits(1);
                let _permit = self.release.acquire().await.unwrap();
            }
            self.inner.responses.lock().unwrap().pop_front().unwrap()
        }
    }

    #[async_trait::async_trait]
    impl DocumentFetch for QueueFetch {
        async fn fetch(&self) -> Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.responses.lock().unwrap().pop_front().unwrap()
        }
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x5a; 32])
    }

    fn signed_document(mut document: serde_json::Value) -> Vec<u8> {
        signed_document_with(&signing_key(), &mut document)
    }

    fn signed_document_with(key: &SigningKey, document: &mut Value) -> Vec<u8> {
        let signature = key.sign(&canonicalize(document).unwrap());
        document["signature"] = serde_json::json!({
            "alg": "ed25519",
            "key_id": "synthetic-reference-test-key",
            "canonicalization": "RFC8785-without-signature-member",
            "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        });
        serde_json::to_vec(&document).unwrap()
    }

    struct RootQueueFetch(Mutex<Option<Vec<u8>>>);

    #[async_trait::async_trait]
    impl crate::tee_root::RootFetch for RootQueueFetch {
        async fn fetch(&self) -> Result<Vec<u8>> {
            self.0
                .lock()
                .unwrap()
                .take()
                .context("root test response was already consumed")
        }
    }

    fn signed_root(
        root_key: &SigningKey,
        document_keys: &[[u8; 32]],
        pair: ReferenceMeasurement,
        floor: [u8; 32],
    ) -> Vec<u8> {
        let host_data = hex::encode(pair.host_data);
        let mut payload = serde_json::json!({
            "format": "gm-tee-root-v1",
            "provider": "kubetee",
            "gm_network": "testnet",
            "revision": 1,
            "issued": 1_800_000_000u64,
            "expires": 1_800_000_000u64 + 30 * 24 * 60 * 60,
            "kubetee": {
                "document_keys": document_keys.iter().map(hex::encode).collect::<Vec<_>>(),
                "document_floor": {"version": 17, "sha256": hex::encode(floor)},
                "releases": [{
                    "measurement": hex::encode(pair.measurement),
                    "host_data": host_data,
                    "image_ref": "example.invalid/root-test@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "initdata_sha384": format!("{host_data}{}", "b".repeat(32)),
                    "published_at": "2026-12-17T00:00:00Z"
                }]
            }
        });
        payload.sort_all_objects();
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let signature = root_key.sign(&payload_bytes);
        serde_json::to_vec(&serde_json::json!({
            "payload": String::from_utf8(payload_bytes).unwrap(),
            "signatures": [{
                "key": hex::encode(root_key.verifying_key().as_bytes()),
                "sig": hex::encode(signature.to_bytes())
            }]
        }))
        .unwrap()
    }

    fn release(measurement: [u8; 48], host_data: [u8; 32]) -> serde_json::Value {
        serde_json::json!({
            "image_ref": "example.invalid/synthetic@sha256:unused-for-admission",
            "measurement": hex::encode(measurement),
            "host_data": hex::encode(host_data),
            "measured_at": "2026-12-02T00:00:00Z",
            "pods": [],
        })
    }

    #[tokio::test]
    async fn document_work_runs_off_the_reactor_and_finishes_a_cancelled_refresh() {
        // The clock is read during validation, after signature verification
        // and before committing the new head. Stop the worker at that point.
        let reactor = std::thread::current().id();
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, pause) = tokio::sync::oneshot::channel();
        let gate = Mutex::new(Some((started, pause)));
        let clock: Clock = Arc::new(move || {
            if let Some((started, pause)) = gate.lock().unwrap().take() {
                let worker = std::thread::current().id();
                started.send(worker).unwrap();
                if worker != reactor {
                    let _ = pause.blocking_recv();
                }
            }
            "2026-12-08T11:00:00Z".parse().unwrap()
        });
        let state = StateDir::new();
        let document = state_document(9);
        let digest = signed_digest(&document);
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![Ok(document)]),
            signing_key().verifying_key(),
            Settings {
                state_dir: Some(state.0.clone()),
                ..Settings::default()
            },
            clock,
        );
        let task = tokio::spawn({
            let cache = cache.clone();
            async move { cache.refresh().await }
        });
        let wait = Duration::from_secs(5);
        let worker = tokio::time::timeout(wait, observed).await.unwrap().unwrap();
        assert_ne!(
            worker, reactor,
            "document validation blocked the async worker"
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(
            cache.inner.refresh.try_lock().is_err(),
            "another refresh could start"
        );
        release.send(()).unwrap();
        let _done = tokio::time::timeout(wait, cache.inner.refresh.lock())
            .await
            .unwrap();
        assert_eq!(state.mark(), "9\n");
        assert_eq!(state.digest(), Some(digest));
        assert!(admits(&cache));
    }

    #[tokio::test]
    async fn concurrent_misses_share_one_refresh_flight() {
        let measurement = [0xc1; 48];
        let host_data = [0xd1; 32];
        let document = signed_document(cache_document(7, vec![release(measurement, host_data)]));
        let fetcher = Arc::new(CoordinatedFetch {
            inner: QueueFetch {
                responses: Mutex::new(VecDeque::from([
                    Ok(document),
                    Err(anyhow::anyhow!("duplicate network fetch")),
                ])),
                calls: AtomicUsize::new(0),
            },
            started: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
        });
        let cache = ReferenceCache::with_fetcher(fetcher.clone(), signing_key().verifying_key());
        let first = tokio::spawn({
            let cache = cache.clone();
            async move { cache.ensure_member(&measurement, &host_data).await }
        });
        let _started = fetcher.started.acquire().await.unwrap();
        let second = tokio::spawn({
            let cache = cache.clone();
            async move { cache.ensure_member(&measurement, &host_data).await }
        });
        tokio::task::yield_now().await;
        fetcher.release.add_permits(1);

        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        assert_eq!(fetcher.inner.calls(), 1);
    }

    #[tokio::test]
    async fn concurrent_unknown_pairs_share_the_negative_refresh_result() {
        let measurement = [0xe1; 48];
        let host_data = [0xf1; 32];
        let document = signed_document(cache_document(8, vec![release([0xe2; 48], host_data)]));
        let fetcher = Arc::new(CoordinatedFetch {
            inner: QueueFetch {
                responses: Mutex::new(VecDeque::from([
                    Ok(document),
                    Err(anyhow::anyhow!("duplicate network fetch")),
                ])),
                calls: AtomicUsize::new(0),
            },
            started: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
        });
        let cache = ReferenceCache::with_fetcher(fetcher.clone(), signing_key().verifying_key());
        let first = tokio::spawn({
            let cache = cache.clone();
            async move { cache.ensure_member(&measurement, &host_data).await }
        });
        let _started = fetcher.started.acquire().await.unwrap();
        let second = tokio::spawn({
            let cache = cache.clone();
            async move { cache.ensure_member(&measurement, &host_data).await }
        });
        tokio::task::yield_now().await;
        fetcher.release.add_permits(1);

        assert!(first.await.unwrap().is_err());
        assert!(second.await.unwrap().is_err());
        assert_eq!(fetcher.inner.calls(), 1);
    }

    #[tokio::test]
    async fn an_unknown_pair_triggers_immediate_refresh_and_admits_a_new_release() {
        let old_measurement = [0x61; 48];
        let new_measurement = [0x62; 48];
        let host_data = [0x71; 32];
        let first = signed_document(cache_document(1, vec![release(old_measurement, host_data)]));
        let second = signed_document(cache_document(
            2,
            vec![
                release(old_measurement, host_data),
                release(new_measurement, host_data),
            ],
        ));
        let fetcher = QueueFetch::new(vec![Ok(first), Ok(second)]);
        let cache = ReferenceCache::with_fetcher(fetcher.clone(), signing_key().verifying_key());

        cache
            .ensure_member(&old_measurement, &host_data)
            .await
            .unwrap();
        cache
            .ensure_member(&new_measurement, &host_data)
            .await
            .unwrap();
        assert_eq!(
            fetcher.calls(),
            2,
            "the miss fetched the newer signed document once"
        );
    }

    #[tokio::test]
    async fn an_identical_background_document_is_an_idempotent_refresh() {
        let measurement = [0x01; 48];
        let host_data = [0x02; 32];
        let document = signed_document(cache_document(12, vec![release(measurement, host_data)]));
        let fetcher = QueueFetch::new(vec![Ok(document.clone()), Ok(document)]);
        let cache = ReferenceCache::with_fetcher(fetcher, signing_key().verifying_key());

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        cache.refresh().await.unwrap();
        cache.ensure_member(&measurement, &host_data).await.unwrap();
    }

    #[tokio::test]
    async fn a_newer_signed_document_that_fails_validation_stops_admissions() {
        let measurement = [0x81; 48];
        let host_data = [0x91; 32];
        let listed = || vec![release(measurement, host_data)];
        let mut malformed_entry = release([0x82; 48], [0x92; 32]);
        malformed_entry["measurement"] = Value::from("00");
        let mut retired = cache_document(2, listed());
        retired["status"] = Value::from("retired");
        let mut no_start = cache_document(2, listed());
        no_start.as_object_mut().unwrap().remove("not_before");
        for (newer, expected) in [
            (cache_document(2, vec![malformed_entry]), "96 hexadecimal"),
            (retired, "status is not active"),
            (no_start, "has no not_before"),
        ] {
            let fetcher = QueueFetch::new(vec![
                Ok(signed_document(cache_document(1, listed()))),
                Ok(signed_document(newer)),
                Ok(signed_document(cache_document(1, listed()))),
                Ok(signed_document(cache_document(3, listed()))),
            ]);
            let cache =
                ReferenceCache::with_fetcher(fetcher.clone(), signing_key().verifying_key());
            cache.refresh().await.unwrap();
            assert!(cache.contains(&measurement, &host_data));

            let error = cache.refresh().await.unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{error:#}");
            assert!(!cache.contains(&measurement, &host_data), "{expected}");

            let error = cache.refresh().await.unwrap_err();
            assert!(
                format!("{error:#}").contains("below the highest version 2"),
                "{error:#}"
            );
            assert!(!cache.contains(&measurement, &host_data), "{expected}");

            cache.refresh().await.unwrap();
            assert!(cache.contains(&measurement, &host_data), "{expected}");
        }
    }

    #[tokio::test]
    async fn an_older_signed_document_changes_nothing_but_equivocation_refuses() {
        let measurement = [0x81; 48];
        let host_data = [0x91; 32];
        for version in [4, 5] {
            let mut retired = cache_document(version, vec![]);
            retired["status"] = Value::from("retired");
            let fetcher = QueueFetch::new(vec![
                Ok(signed_document(cache_document(
                    5,
                    vec![release(measurement, host_data)],
                ))),
                Ok(signed_document(retired)),
            ]);
            let cache = ReferenceCache::with_fetcher(fetcher, signing_key().verifying_key());
            cache.refresh().await.unwrap();
            cache.refresh().await.unwrap_err();
            assert_eq!(
                cache.contains(&measurement, &host_data),
                version == 4,
                "version {version}"
            );
        }
    }

    #[tokio::test]
    async fn a_document_whose_signature_fails_leaves_the_cached_one_in_force() {
        let measurement = [0x81; 48];
        let host_data = [0x91; 32];
        let mut retired = cache_document(9, vec![]);
        retired["status"] = Value::from("retired");
        let mut forged: Value = serde_json::from_slice(&signed_document(retired)).unwrap();
        forged["version"] = Value::from(10);
        let fetcher = QueueFetch::new(vec![
            Ok(signed_document(cache_document(
                1,
                vec![release(measurement, host_data)],
            ))),
            Ok(serde_json::to_vec(&forged).unwrap()),
            Ok(b"not a document".to_vec()),
        ]);
        let cache = ReferenceCache::with_fetcher(fetcher, signing_key().verifying_key());
        cache.refresh().await.unwrap();

        let error = cache.refresh().await.unwrap_err();
        assert!(format!("{error:#}").contains("signature"), "{error:#}");
        assert!(cache.contains(&measurement, &host_data));
        cache.refresh().await.unwrap_err();
        assert!(cache.contains(&measurement, &host_data));
    }

    struct StateDir(PathBuf);

    impl StateDir {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let directory = std::env::temp_dir().join(format!(
                "gm-kubetee-state-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir(&directory).unwrap();
            Self(directory)
        }

        fn file(&self) -> PathBuf {
            self.0.join(STATE_FILE)
        }

        fn mark(&self) -> String {
            let stored = std::fs::read_to_string(self.file()).unwrap();
            let version = stored.split_ascii_whitespace().next().unwrap();
            format!("{version}\n")
        }

        fn digest(&self) -> Option<String> {
            let stored = std::fs::read_to_string(self.file()).unwrap();
            stored
                .split_ascii_whitespace()
                .nth(1)
                .map(ToOwned::to_owned)
        }

        fn has_temporary_files(&self) -> bool {
            std::fs::read_dir(&self.0)
                .unwrap()
                .filter_map(std::result::Result::ok)
                .any(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
        }

        #[cfg(unix)]
        fn set_mode(&self, mode: u32) {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    impl Drop for StateDir {
        fn drop(&mut self) {
            #[cfg(unix)]
            self.set_mode(0o700);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const STATE_MEASUREMENT: [u8; 48] = [0x81; 48];
    const STATE_HOST_DATA: [u8; 32] = [0x91; 32];

    fn state_document(version: u64) -> Vec<u8> {
        signed_document(cache_document(
            version,
            vec![release(STATE_MEASUREMENT, STATE_HOST_DATA)],
        ))
    }

    /// A fresh process: a new cache over the state directory at `directory`.
    fn started(directory: &Path, responses: Vec<Result<Vec<u8>>>) -> ReferenceCache {
        ReferenceCache::with_settings(
            QueueFetch::new(responses),
            signing_key().verifying_key(),
            Settings {
                state_dir: Some(directory.to_owned()),
                ..Settings::default()
            },
            system_clock(),
        )
    }

    fn admits(cache: &ReferenceCache) -> bool {
        cache.contains(&STATE_MEASUREMENT, &STATE_HOST_DATA)
    }

    fn signed_digest(bytes: &[u8]) -> String {
        let mut document: Value = serde_json::from_slice(bytes).unwrap();
        document
            .as_object_mut()
            .unwrap()
            .remove("signature")
            .unwrap();
        hex::encode(sha2::Sha256::digest(canonicalize(&document).unwrap()))
    }

    fn two_member_state_document(version: u64) -> Value {
        let mut document = cache_document(
            version,
            vec![
                release(STATE_MEASUREMENT, STATE_HOST_DATA),
                release([0x82; 48], [0x92; 32]),
            ],
        );
        document["attestation"]["machine_identity"]["active"] = serde_json::json!([
            {"type": "amd-sev-snp-chip-id", "chip_id": SYNTHETIC_CHIP},
            {
                "type": "amd-sev-snp-chip-id",
                "chip_id": hex::encode([0x72; 64]),
            },
        ]);
        document
    }

    #[tokio::test]
    async fn a_first_run_adopts_the_first_verified_version_and_persists_it() {
        let state = StateDir::new();
        let seven = state_document(7);
        let nine = state_document(9);
        let nine_digest = signed_digest(&nine);
        let cache = started(&state.0, vec![Ok(seven), Ok(nine)]);
        assert!(!state.file().exists());
        cache.refresh().await.unwrap();
        assert!(admits(&cache));
        assert_eq!(state.mark(), "7\n");
        cache.refresh().await.unwrap();
        assert_eq!(state.mark(), "9\n");
        assert_eq!(state.digest().as_deref(), Some(nine_digest.as_str()));
        assert!(!state.has_temporary_files());
    }

    #[test]
    fn production_uses_the_default_state_directory_and_pinned_signed_head() {
        assert_eq!(
            production_state_dir(None).unwrap(),
            PathBuf::from(DEFAULT_STATE_DIRECTORY)
        );
        let state = StateDir::new();
        assert_eq!(
            production_state_dir(Some(state.0.to_str().unwrap())).unwrap(),
            state.0
        );
        let high_water = HighWater::new(Some(state.0.clone()), Some(INITIAL_SIGNED_HEAD));
        assert!(high_water
            .raise(INITIAL_SIGNED_HEAD.version - 1, [0; 32], None)
            .is_err());
        assert!(high_water
            .raise(INITIAL_SIGNED_HEAD.version, [0; 32], None)
            .is_err());
    }

    #[test]
    fn recording_the_bootstrap_head_persists_its_digest() {
        let bootstrap = INITIAL_SIGNED_HEAD;
        let digest = bootstrap.digest.unwrap();
        for legacy in [false, true] {
            let state = StateDir::new();
            if legacy {
                std::fs::write(state.file(), format!("{}\n", bootstrap.version)).unwrap();
            }
            let mark = HighWater::new(Some(state.0.clone()), Some(bootstrap));
            mark.raise(bootstrap.version, digest, None).unwrap();
            assert_eq!(HighWater::read(&state.file()).unwrap(), Some(bootstrap));
        }
    }

    #[tokio::test]
    async fn strict_withdrawal_already_recorded_by_another_process_stops_admission() {
        let state = StateDir::new();
        let mut withdrawal = cache_document(2, vec![release(STATE_MEASUREMENT, STATE_HOST_DATA)]);
        withdrawal.as_object_mut().unwrap().remove("not_after");
        withdrawal["attestation"]["machine_identity"]["active"] = serde_json::json!([]);
        let withdrawal = signed_document(withdrawal);
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![Ok(state_document(1)), Ok(withdrawal.clone())]),
            signing_key().verifying_key(),
            Settings {
                require_not_after: true,
                state_dir: Some(state.0.clone()),
                ..Settings::default()
            },
            system_clock(),
        );
        cache.refresh().await.unwrap();
        assert!(admits(&cache));
        let other = started(&state.0, vec![Ok(withdrawal)]);
        other.refresh().await.unwrap();
        assert_eq!(state.mark(), "2\n");
        let error = cache.refresh().await.unwrap_err();
        assert!(
            format!("{error:#}").contains("has no not_after"),
            "{error:#}"
        );
        assert!(!admits(&cache));
    }

    #[tokio::test]
    async fn a_state_read_error_cannot_hide_a_signed_withdrawal() {
        let state = StateDir::new();
        let report = reviewed_report();
        let initial = republished(9, |_| {});
        let withdrawal = republished(10, |document| {
            document["release_measurements"] = serde_json::json!([]);
        });
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![
                Ok(initial.clone()),
                Ok(withdrawal.clone()),
                Ok(initial),
            ]),
            signing_key().verifying_key(),
            Settings {
                state_dir: Some(state.0.clone()),
                ..Settings::default()
            },
            moving_clock("2026-12-02T00:00:00Z").0,
        );
        cache.ensure_snp(&report).await.unwrap();
        let approval = cache.approval(&report);
        assert!(approval.holds());
        let prior = std::fs::read(state.file()).unwrap();
        std::fs::write(state.file(), b"corrupt").unwrap();
        let error = cache.refresh().await.unwrap_err();
        assert!(format!("{error:#}").contains("version state"), "{error:#}");
        assert!(!approval.holds());

        std::fs::write(state.file(), prior).unwrap();
        cache.refresh().await.unwrap_err();
        assert!(!approval.holds());
        assert_eq!(state.digest(), Some(signed_digest(&withdrawal)));
    }

    #[tokio::test]
    async fn a_refused_digest_survives_loss_of_the_state_file_in_process() {
        let state = StateDir::new();
        let mut retired = cache_document(10, vec![]);
        retired["status"] = "retired".into();
        let cache = started(
            &state.0,
            vec![
                Ok(signed_document(retired)),
                Ok(state_document(10)),
                Ok(state_document(11)),
            ],
        );
        cache.refresh().await.unwrap_err();
        assert_eq!(state.mark(), "10\n");
        std::fs::remove_file(state.file()).unwrap();
        let error = cache.refresh().await.unwrap_err();
        assert!(
            format!("{error:#}").contains("conflicting signed digest"),
            "{error:#}"
        );
        assert!(!admits(&cache));
        cache.refresh().await.unwrap();
        assert!(admits(&cache));
    }

    #[tokio::test]
    async fn a_conflict_with_a_newer_shared_head_retires_the_local_cache() {
        let state = StateDir::new();
        let cache = started(
            &state.0,
            vec![Ok(state_document(9)), Ok(state_document(10))],
        );
        cache.refresh().await.unwrap();
        assert!(admits(&cache));
        let withdrawal = signed_document(cache_document(10, vec![]));
        let other = started(&state.0, vec![Ok(withdrawal)]);
        other.refresh().await.unwrap();
        let error = cache.refresh().await.unwrap_err();
        assert!(
            format!("{error:#}").contains("conflicting signed digest"),
            "{error:#}"
        );
        assert!(!admits(&cache));
    }

    #[test]
    fn independent_high_water_marks_cannot_overwrite_a_newer_version() {
        let state = StateDir::new();
        let stale = HighWater::new(Some(state.0.clone()), None);
        let current = HighWater::new(Some(state.0.clone()), None);
        assert!(!state.file().exists());

        current.raise(3, [3; 32], None).unwrap();
        let error = stale.raise(2, [2; 32], None).unwrap_err();
        assert!(
            format!("{error:#}").contains("below the highest version 3"),
            "{error:#}"
        );
        assert_eq!(state.mark(), "3\n");
        let current_digest = hex::encode([3; 32]);
        assert_eq!(state.digest().as_deref(), Some(current_digest.as_str()));
    }

    #[tokio::test]
    async fn a_restart_refuses_an_older_signed_document_and_accepts_the_same_version() {
        let state = StateDir::new();
        let first = started(&state.0, vec![Ok(state_document(9))]);
        first.refresh().await.unwrap();
        drop(first);

        let restarted = started(
            &state.0,
            vec![
                Ok(state_document(8)),
                Ok(state_document(9)),
                Ok(state_document(8)),
            ],
        );
        let error = restarted.refresh().await.unwrap_err();
        assert!(
            format!("{error:#}").contains("version 8 is below the highest version 9"),
            "{error:#}"
        );
        assert!(!admits(&restarted));

        restarted.refresh().await.unwrap();
        assert!(admits(&restarted));
        assert_eq!(state.mark(), "9\n");

        restarted.refresh().await.unwrap_err();
        assert_eq!(state.mark(), "9\n");
    }

    #[tokio::test]
    async fn a_signed_version_cannot_change_its_persisted_digest() {
        let state = StateDir::new();
        let original = state_document(9);
        let original_digest = signed_digest(&original);
        let mut changed = cache_document(9, vec![release(STATE_MEASUREMENT, STATE_HOST_DATA)]);
        changed["release_measurements"][0]["image_ref"] =
            "example.invalid/other-image@sha256:unused".into();
        let cache = started(
            &state.0,
            vec![
                Ok(original.clone()),
                Ok(signed_document(changed)),
                Ok(original),
            ],
        );
        cache.refresh().await.unwrap();
        let error = cache.refresh().await.unwrap_err();
        assert!(
            format!("{error:#}").contains("conflicting signed digest"),
            "{error:#}"
        );
        assert!(!admits(&cache));
        assert_eq!(state.digest().as_deref(), Some(original_digest.as_str()));

        cache.refresh().await.unwrap();
        assert!(admits(&cache));
    }

    #[tokio::test]
    async fn a_refused_newer_document_raises_the_persisted_mark() {
        let state = StateDir::new();
        let mut retired = cache_document(12, vec![]);
        retired["status"] = Value::from("retired");
        let cache = started(
            &state.0,
            vec![Ok(state_document(9)), Ok(signed_document(retired))],
        );
        cache.refresh().await.unwrap();
        cache.refresh().await.unwrap_err();
        assert!(!admits(&cache));
        assert_eq!(state.mark(), "12\n");

        let restarted = started(&state.0, vec![Ok(state_document(9))]);
        restarted.refresh().await.unwrap_err();
        assert!(!admits(&restarted));
    }

    #[tokio::test]
    async fn a_newer_document_for_another_verifier_time_or_setting_changes_nothing() {
        type Change = fn(&mut Value);
        let changes: [(Change, &str, bool); 8] = [
            (
                |d| d["schema"] = "kubetee.tee-measurements/3".into(),
                "schema is not",
                false,
            ),
            (|d| d["role"] = "firecrawl".into(), "role is not", false),
            (|d| d["tee"] = "tdx".into(), "tee is not", false),
            (
                |d| d["runtime_class"] = "kata-qemu-tdx-runtime-rs".into(),
                "runtime_class is not",
                false,
            ),
            (
                |d| {
                    d["role"] = "firecrawl".into();
                    d["status"] = "retired".into();
                },
                "role is not",
                false,
            ),
            (
                |d| d["not_before"] = "2099-01-01T00:00:00Z".into(),
                "not yet valid",
                false,
            ),
            (
                |d| {
                    d["not_before"] = "2099-01-01T00:00:00Z".into();
                    d["status"] = "retired".into();
                },
                "not yet valid",
                false,
            ),
            (
                |d| {
                    d.as_object_mut().unwrap().remove("not_after");
                },
                REQUIRE_NOT_AFTER_ENV,
                true,
            ),
        ];
        for (change, expected, require_not_after) in changes {
            let state = StateDir::new();
            let mut newer = cache_document(2, vec![release(STATE_MEASUREMENT, STATE_HOST_DATA)]);
            change(&mut newer);
            let cache = ReferenceCache::with_settings(
                QueueFetch::new(vec![
                    Ok(state_document(1)),
                    Ok(signed_document(newer)),
                    Ok(state_document(1)),
                ]),
                signing_key().verifying_key(),
                Settings {
                    require_not_after,
                    state_dir: Some(state.0.clone()),
                    ..Settings::default()
                },
                system_clock(),
            );
            cache.refresh().await.unwrap();

            let error = cache.refresh().await.unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{error:#}");
            assert!(admits(&cache), "{expected}");
            assert_eq!(state.mark(), "1\n", "{expected}");

            cache.refresh().await.unwrap();
            assert!(admits(&cache), "{expected}");
        }
    }

    #[tokio::test]
    async fn strict_deadline_setting_applies_signed_withdrawals_before_rejecting_the_document() {
        type Change = fn(&mut Value);
        let changes: [(&str, Change); 3] = [
            ("one chip removal", |document| {
                document["attestation"]["machine_identity"]["active"] = serde_json::json!([
                    {
                        "type": "amd-sev-snp-chip-id",
                        "chip_id": hex::encode([0x72; 64]),
                    },
                ]);
            }),
            ("one release removal", |document| {
                document["release_measurements"] =
                    serde_json::json!([release([0x82; 48], [0x92; 32]),]);
            }),
            ("whole-fleet withdrawal", |document| {
                document["attestation"]["machine_identity"]["active"] = Vec::<Value>::new().into();
                document["release_measurements"] = Vec::<Value>::new().into();
            }),
        ];

        for (name, change) in changes {
            let mut withdrawal = two_member_state_document(2);
            withdrawal.as_object_mut().unwrap().remove("not_after");
            change(&mut withdrawal);
            let cache = ReferenceCache::with_settings(
                QueueFetch::new(vec![
                    Ok(signed_document(two_member_state_document(1))),
                    Ok(signed_document(withdrawal)),
                ]),
                signing_key().verifying_key(),
                Settings {
                    require_not_after: true,
                    ..Settings::default()
                },
                system_clock(),
            );
            cache.refresh().await.unwrap();
            assert!(admits(&cache), "{name}: initial document was not admitted");

            let error = cache.refresh().await.unwrap_err();
            assert!(
                format!("{error:#}").contains("has no not_after"),
                "{error:#}"
            );
            assert!(!admits(&cache), "{name}: prior admission remains active");
        }
    }

    #[tokio::test]
    async fn strict_deadline_cannot_hide_a_policy_change_or_raised_floor() {
        let report = reviewed_report();
        let initial = republished(17, |doc| doc["not_after"] = "2026-12-03T00:00:00Z".into());
        for field in ["guest_policy", "bootloader", "tee", "snp", "microcode"] {
            let state = StateDir::new();
            let update = republished(18, |doc| {
                if field == "guest_policy" {
                    doc["snp"]["policy"][field] = "0x0000000000020000".into();
                    doc["snp"]["policy"]["smt_allowed"] = false.into();
                } else {
                    doc["snp"]["tcb"][field] = 255.into();
                }
            });
            let cache = ReferenceCache::with_settings(
                QueueFetch::new(vec![Ok(initial.clone()), Ok(update.clone())]),
                signing_key().verifying_key(),
                Settings {
                    require_not_after: true,
                    state_dir: Some(state.0.clone()),
                    ..Settings::default()
                },
                moving_clock("2026-12-02T00:00:00Z").0,
            );
            cache.ensure_snp(&report).await.unwrap();
            let approval = standing(&cache, &report);
            assert!(approval.holds());
            let error = cache.refresh().await.unwrap_err();
            assert!(format!("{error:#}").contains("has no not_after"));
            assert!(
                !approval.holds(),
                "{field} update left the old approval in force"
            );
            assert_eq!(state.mark(), "18\n");
            assert_eq!(state.digest(), Some(signed_digest(&update)));
        }
    }

    #[tokio::test]
    async fn strict_deadline_preserves_partial_withdrawals_across_restart() {
        let state = StateDir::new();
        let grant = signed_document(two_member_state_document(1));
        started(&state.0, vec![Ok(grant.clone())])
            .refresh()
            .await
            .unwrap();
        // On restart only the old digest is available for comparison.
        let mut partial = two_member_state_document(2);
        partial.as_object_mut().unwrap().remove("not_after");
        partial["release_measurements"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        let withdrawal = signed_document(partial);
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![Ok(withdrawal.clone()), Ok(grant)]),
            signing_key().verifying_key(),
            Settings {
                require_not_after: true,
                state_dir: Some(state.0.clone()),
                ..Settings::default()
            },
            system_clock(),
        );
        assert!(cache.refresh().await.is_err());
        assert!(
            cache.refresh().await.is_err(),
            "accepted the withdrawn grant"
        );
        assert!(!admits(&cache));
        assert_eq!(state.mark(), "2\n");
        assert_eq!(state.digest(), Some(signed_digest(&withdrawal)));
    }

    #[tokio::test]
    async fn strict_deadline_still_detects_same_version_equivocation() {
        let state = StateDir::new();
        let mut other = two_member_state_document(1);
        other.as_object_mut().unwrap().remove("not_after");
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![Ok(state_document(1)), Ok(signed_document(other))]),
            signing_key().verifying_key(),
            Settings {
                require_not_after: true,
                state_dir: Some(state.0.clone()),
                ..Settings::default()
            },
            system_clock(),
        );
        cache.refresh().await.unwrap();
        assert!(admits(&cache));
        let error = cache.refresh().await.unwrap_err();
        assert!(
            !admits(&cache),
            "conflicting digest left the old grant active"
        );
        assert!(error.is::<HeadConflict>());
        assert_eq!(state.digest(), Some(signed_digest(&state_document(1))));
    }

    #[tokio::test]
    async fn a_newer_expired_document_stops_admissions_and_records_its_signed_head() {
        let state = StateDir::new();
        let mut expired = cache_document(2, vec![release(STATE_MEASUREMENT, STATE_HOST_DATA)]);
        expired["not_after"] = "2026-12-02T00:00:00Z".into();
        let expired = signed_document(expired);
        let cache = started(
            &state.0,
            vec![
                Ok(state_document(1)),
                Ok(expired.clone()),
                Ok(state_document(1)),
                Ok(state_document(3)),
            ],
        );
        cache.refresh().await.unwrap();

        let error = cache.refresh().await.unwrap_err();
        assert!(format!("{error:#}").contains("is expired"), "{error:#}");
        assert!(!admits(&cache));
        assert_eq!(state.mark(), "2\n");
        let expired_digest = signed_digest(&expired);
        assert_eq!(state.digest().as_deref(), Some(expired_digest.as_str()));

        cache.refresh().await.unwrap_err();
        assert!(!admits(&cache));
        cache.refresh().await.unwrap();
        assert!(admits(&cache));
        assert_eq!(state.mark(), "3\n");

        let restarted = started(&state.0, vec![Ok(expired)]);
        restarted.refresh().await.unwrap_err();
        assert_eq!(state.mark(), "3\n");
    }

    #[tokio::test]
    async fn an_expired_document_on_a_first_run_records_its_signed_head() {
        let state = StateDir::new();
        let mut expired = cache_document(5, vec![]);
        expired["not_after"] = "2026-12-02T00:00:00Z".into();
        let expired = signed_document(expired);
        let cache = started(&state.0, vec![Ok(expired.clone()), Ok(state_document(4))]);
        cache.refresh().await.unwrap_err();
        assert_eq!(state.mark(), "5\n");
        let expired_digest = signed_digest(&expired);
        assert_eq!(state.digest().as_deref(), Some(expired_digest.as_str()));
        cache.refresh().await.unwrap_err();
        assert!(!admits(&cache));
        assert_eq!(state.mark(), "5\n");

        let restarted = started(&state.0, vec![Ok(state_document(4))]);
        restarted.refresh().await.unwrap_err();
        assert!(!admits(&restarted));
    }

    #[tokio::test]
    async fn a_missing_state_directory_admits_nothing() {
        let state = StateDir::new();
        let missing = state.0.join("absent");
        let cache = started(&missing, vec![Ok(state_document(9)), Ok(state_document(9))]);
        let error = cache.refresh().await.unwrap_err();
        assert!(format!("{error:#}").contains(STATE_DIR_ENV), "{error:#}");
        assert!(!admits(&cache));

        std::fs::create_dir(&missing).unwrap();
        cache.refresh().await.unwrap();
        assert!(admits(&cache));
    }

    #[tokio::test]
    async fn a_corrupt_state_file_admits_nothing() {
        for corrupt in [
            &b""[..],
            b"\n",
            b"nine\n",
            b"09\n",
            b"0\n",
            b"9 \n",
            b"9\n\n",
            b"-9\n",
            b"+9\n",
            b"18446744073709551616\n",
            b"\xff\xfe",
        ] {
            let state = StateDir::new();
            std::fs::write(state.file(), corrupt).unwrap();
            let cache = started(&state.0, vec![Ok(state_document(9)), Ok(state_document(9))]);
            for _ in 0..2 {
                let error = cache.refresh().await.unwrap_err();
                assert!(
                    format!("{error:#}").contains("version state"),
                    "{corrupt:?}: {error:#}"
                );
                assert!(!admits(&cache), "{corrupt:?}");
            }
            assert_eq!(std::fs::read(state.file()).unwrap(), corrupt);
        }
    }

    #[tokio::test]
    async fn a_state_file_that_is_not_a_file_admits_nothing() {
        let state = StateDir::new();
        std::fs::create_dir(state.file()).unwrap();
        let cache = started(&state.0, vec![Ok(state_document(9))]);
        cache.refresh().await.unwrap_err();
        assert!(!admits(&cache));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_refused_head_is_persisted_when_storage_recovers() {
        let state = StateDir::new();
        let mut expired = cache_document(10, vec![]);
        expired["not_after"] = "2026-12-02T00:00:00Z".into();
        let expired = signed_document(expired);
        let cache = started(
            &state.0,
            vec![
                Ok(state_document(9)),
                Ok(expired.clone()),
                Err(anyhow::anyhow!("offline")),
                Ok(expired.clone()),
            ],
        );
        cache.refresh().await.unwrap();
        state.set_mode(0o500);
        if std::fs::File::create(state.0.join("probe")).is_ok() {
            return;
        }
        let error = cache.refresh().await.unwrap_err();
        assert!(format!("{error:#}").contains("persist"), "{error:#}");
        assert!(!admits(&cache));
        assert_eq!(state.mark(), "9\n");

        state.set_mode(0o700);
        let error = cache.refresh().await.unwrap_err();
        assert!(format!("{error:#}").contains("offline"), "{error:#}");
        assert_eq!(state.mark(), "10\n");
        assert_eq!(state.digest(), Some(signed_digest(&expired)));
        let error = cache.refresh().await.unwrap_err();
        assert!(format!("{error:#}").contains("is expired"), "{error:#}");
        assert!(!admits(&cache));
        let restarted = started(&state.0, vec![Ok(state_document(9))]);
        restarted.refresh().await.unwrap_err();
        assert!(!admits(&restarted));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_visible_rename_cannot_replace_a_successful_directory_sync() {
        let state = StateDir::new();
        // Search and write allow the rename. Without read permission the
        // directory cannot be opened for sync, even though the file is visible.
        state.set_mode(0o300);
        if std::fs::File::open(&state.0).is_ok() {
            return; // Privileged users can ignore directory modes.
        }
        let cache = started(&state.0, vec![Ok(state_document(9)), Ok(state_document(9))]);
        for _ in 0..2 {
            let error = cache.refresh().await.unwrap_err();
            assert!(
                error.to_string().contains("sync KubeTEE state directory"),
                "{error:#}"
            );
            assert_eq!(state.mark(), "9\n");
            assert!(!admits(&cache));
        }

        let restarted = started(&state.0, vec![Ok(state_document(9)), Ok(state_document(9))]);
        restarted.refresh().await.unwrap_err();
        assert!(!admits(&restarted));
        state.set_mode(0o700);
        restarted.refresh().await.unwrap();
        assert!(admits(&restarted));
        cache.refresh().await.unwrap();
        assert!(admits(&cache));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_read_only_state_directory_admits_no_document_it_cannot_record() {
        let state = StateDir::new();
        let first = started(&state.0, vec![Ok(state_document(9))]);
        first.refresh().await.unwrap();
        drop(first);
        state.set_mode(0o500);
        if std::fs::File::create(state.0.join("probe")).is_ok() {
            // Running as a user that ignores directory modes.
            return;
        }

        let restarted = started(
            &state.0,
            vec![
                Ok(state_document(9)),
                Ok(state_document(10)),
                Ok(state_document(10)),
            ],
        );
        restarted.refresh().await.unwrap();
        assert!(admits(&restarted), "an unchanged mark needs no write");

        let error = restarted.refresh().await.unwrap_err();
        assert!(format!("{error:#}").contains("persist"), "{error:#}");
        assert!(!admits(&restarted));
        assert_eq!(state.mark(), "9\n");

        state.set_mode(0o700);
        restarted.refresh().await.unwrap();
        assert!(admits(&restarted));
        assert_eq!(state.mark(), "10\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_first_run_in_a_read_only_state_directory_admits_nothing() {
        let state = StateDir::new();
        state.set_mode(0o500);
        if std::fs::File::create(state.0.join("probe")).is_ok() {
            return;
        }
        let cache = started(&state.0, vec![Ok(state_document(9))]);
        cache.refresh().await.unwrap_err();
        assert!(!admits(&cache));
    }

    #[tokio::test]
    async fn requiring_not_after_refuses_a_document_without_one() {
        let mut open_ended = cache_document(1, vec![release(STATE_MEASUREMENT, STATE_HOST_DATA)]);
        open_ended.as_object_mut().unwrap().remove("not_after");
        let open_ended = signed_document(open_ended);
        for (require_not_after, admitted) in [(false, true), (true, false)] {
            let cache = ReferenceCache::with_settings(
                QueueFetch::new(vec![Ok(open_ended.clone()), Ok(state_document(2))]),
                signing_key().verifying_key(),
                Settings {
                    require_not_after,
                    ..Settings::default()
                },
                system_clock(),
            );
            assert_eq!(cache.refresh().await.is_ok(), admitted);
            assert_eq!(admits(&cache), admitted);
            cache.refresh().await.unwrap();
            assert!(admits(&cache));
        }
    }

    #[test]
    fn the_state_and_not_after_settings_are_strict() {
        assert!(!Settings::default().require_not_after);
        assert_eq!(Settings::default().state_dir, None);
        assert!(!require_not_after_from(None).unwrap());
        assert!(!require_not_after_from(Some("false")).unwrap());
        assert!(require_not_after_from(Some("true")).unwrap());
        for refused in ["", "1", "TRUE", "yes", " true"] {
            assert!(require_not_after_from(Some(refused)).is_err(), "{refused}");
        }
        assert_eq!(state_dir_from(None).unwrap(), None);
        assert_eq!(
            state_dir_from(Some("/var/lib/gm")).unwrap(),
            Some(PathBuf::from("/var/lib/gm"))
        );
        for refused in ["", "state", "./state"] {
            assert!(state_dir_from(Some(refused)).is_err(), "{refused}");
        }
    }

    #[test]
    fn multiple_release_entries_ignore_lifecycle_and_pod_labels_but_not_the_pair() {
        let first_measurement = [0x03; 48];
        let second_measurement = [0x04; 48];
        let host_data = [0x05; 32];
        let mut previous = release(first_measurement, host_data);
        previous["status"] = serde_json::Value::from("previous");
        previous["pods"] = serde_json::json!([{"name": "old-pod", "status": "victim"}]);
        let mut upcoming = release(second_measurement, host_data);
        upcoming["status"] = serde_json::Value::from("upcoming");
        upcoming["pods"] = serde_json::json!([]);
        let document = signed_document(cache_document(2, vec![previous, upcoming]));

        let parsed = AuthenticatedDocument::parse_at(
            &document,
            &signing_key().verifying_key(),
            "2026-12-02T00:00:00Z".parse().unwrap(),
            &GM_APPROVED_RELEASES,
        )
        .unwrap();
        assert!(parsed.contains(&first_measurement, &host_data));
        assert!(parsed.contains(&second_measurement, &host_data));
        assert!(!parsed.contains(&first_measurement, &[0x06; 32]));
        assert!(!parsed.contains(&second_measurement, &[0x06; 32]));
    }

    #[tokio::test]
    async fn a_signed_document_with_no_active_chip_replaces_the_cache_and_admits_nothing() {
        let measurement = [0x31; 48];
        let host_data = [0x32; 32];
        let first = signed_document(cache_document(5, vec![release(measurement, host_data)]));
        let mut withdrawal = cache_document(6, vec![release(measurement, host_data)]);
        withdrawal["attestation"]["machine_identity"]["active"] = Vec::<Value>::new().into();
        withdrawal["attestation"]["machine_identity"]["revoked"] =
            serde_json::json!([{"type": "amd-sev-snp-chip-id", "chip_id": SYNTHETIC_CHIP}]);
        let fetcher = QueueFetch::new(vec![
            Ok(first),
            Ok(signed_document(withdrawal)),
            Err(anyhow::anyhow!("offline")),
        ]);
        let cache = ReferenceCache::with_fetcher(fetcher.clone(), signing_key().verifying_key());

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        cache.refresh().await.unwrap();
        let error = cache
            .ensure_member(&measurement, &host_data)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("offline"), "{error:#}");
        assert_eq!(fetcher.calls(), 3, "the withdrawal is not a cached hit");
    }

    /// A wall clock the test moves, starting at `start`.
    fn moving_clock(start: &str) -> (Clock, Arc<std::sync::atomic::AtomicI64>) {
        let start: chrono::DateTime<chrono::Utc> = start.parse().unwrap();
        let offset = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let seconds = offset.clone();
        let clock: Clock =
            Arc::new(move || start + chrono::Duration::seconds(seconds.load(Ordering::SeqCst)));
        (clock, offset)
    }

    fn standing(cache: &ReferenceCache, candidate: &SnpMeasurements) -> SnpApproval {
        SnpApproval {
            cache: cache.clone(),
            candidate: SnpAdmissionCandidate::from(candidate),
        }
    }

    /// The genuine v17 document's content under the synthetic test key, at
    /// `version`, with `change` applied.
    fn republished(version: u64, change: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut value = public_value();
        value["version"] = version.into();
        change(&mut value);
        signed_document(value)
    }

    fn genuine_cache(responses: Vec<Result<Vec<u8>>>) -> (ReferenceCache, Arc<QueueFetch>) {
        let fetcher = QueueFetch::new(responses);
        let (clock, _) = moving_clock("2026-12-02T00:00:00Z");
        let cache = ReferenceCache::with_parts(
            fetcher.clone(),
            signing_key().verifying_key(),
            DEFAULT_MAX_STALENESS,
            clock,
        );
        (cache, fetcher)
    }

    #[tokio::test]
    async fn a_document_that_expires_after_it_was_loaded_admits_nothing() {
        let measurement = [0x41; 48];
        let host_data = [0x42; 32];
        let mut document = cache_document(3, vec![release(measurement, host_data)]);
        document["not_after"] = "2026-12-02T01:00:00Z".into();
        let fetcher = QueueFetch::new(vec![
            Ok(signed_document(document)),
            Err(anyhow::anyhow!("offline")),
        ]);
        let (clock, offset) = moving_clock("2026-12-02T00:00:00Z");
        let cache = ReferenceCache::with_parts(
            fetcher.clone(),
            signing_key().verifying_key(),
            DEFAULT_MAX_STALENESS,
            clock,
        );

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        offset.store(3599, Ordering::SeqCst);
        cache.ensure_member(&measurement, &host_data).await.unwrap();
        assert_eq!(fetcher.calls(), 1, "a fresh hit fetches nothing");

        offset.store(3600, Ordering::SeqCst);
        assert!(!cache.contains(&measurement, &host_data));
        let error = cache
            .ensure_member(&measurement, &host_data)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("offline"), "{error:#}");
        assert_eq!(fetcher.calls(), 2, "expiry forces a refresh");
    }

    #[tokio::test]
    async fn a_refresh_that_returns_the_expired_document_again_admits_nothing() {
        let measurement = [0x43; 48];
        let host_data = [0x44; 32];
        let mut document = cache_document(3, vec![release(measurement, host_data)]);
        document["not_after"] = "2026-12-02T01:00:00Z".into();
        let document = signed_document(document);
        let fetcher = QueueFetch::new(vec![Ok(document.clone()), Ok(document)]);
        let (clock, offset) = moving_clock("2026-12-02T00:00:00Z");
        let cache = ReferenceCache::with_parts(
            fetcher,
            signing_key().verifying_key(),
            DEFAULT_MAX_STALENESS,
            clock,
        );

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        offset.store(3600, Ordering::SeqCst);
        let error = cache
            .ensure_member(&measurement, &host_data)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("is expired"), "{error:#}");
    }

    #[tokio::test(start_paused = true)]
    async fn failed_refreshes_admit_nothing_past_the_staleness_bound() {
        let measurement = [0x45; 48];
        let host_data = [0x46; 32];
        let mut document = cache_document(3, vec![release(measurement, host_data)]);
        document.as_object_mut().unwrap().remove("not_after");
        let document = signed_document(document);
        let fetcher = QueueFetch::new(vec![
            Ok(document.clone()),
            Err(anyhow::anyhow!("offline")),
            Err(anyhow::anyhow!("still offline")),
            Ok(document),
        ]);
        let cache = ReferenceCache::with_fetcher(fetcher.clone(), signing_key().verifying_key());

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        tokio::time::advance(Duration::from_secs(300)).await;
        let error = cache.refresh().await.unwrap_err();
        assert!(format!("{error:#}").contains("offline"), "{error:#}");
        tokio::time::advance(Duration::from_secs(299)).await;
        cache.ensure_member(&measurement, &host_data).await.unwrap();
        assert_eq!(fetcher.calls(), 2, "a hit inside the bound fetches nothing");

        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!cache.contains(&measurement, &host_data));
        let error = cache
            .ensure_member(&measurement, &host_data)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("still offline"), "{error:#}");

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        assert_eq!(
            fetcher.calls(),
            4,
            "an authenticated refresh restores admission"
        );
        tokio::time::advance(Duration::from_secs(599)).await;
        assert!(cache.contains(&measurement, &host_data));
    }

    #[test]
    fn the_staleness_bound_can_only_be_shortened() {
        assert_eq!(DEFAULT_MAX_STALENESS, Duration::from_secs(600));
        assert_eq!(max_staleness_from(None).unwrap(), DEFAULT_MAX_STALENESS);
        assert_eq!(
            max_staleness_from(Some("60")).unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(
            max_staleness_from(Some("600")).unwrap(),
            DEFAULT_MAX_STALENESS
        );
        for refused in [
            "59",
            "601",
            "0",
            "-1",
            "1.5",
            "",
            "10m",
            "18446744073709551616",
        ] {
            assert!(
                max_staleness_from(Some(refused)).is_err(),
                "accepted {refused:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_signed_release_list_with_no_entry_admits_nothing() {
        let measurement = [0x47; 48];
        let host_data = [0x48; 32];
        let fetcher = QueueFetch::new(vec![
            Ok(signed_document(cache_document(
                5,
                vec![release(measurement, host_data)],
            ))),
            Ok(signed_document(cache_document(6, Vec::new()))),
            Err(anyhow::anyhow!("offline")),
        ]);
        let cache = ReferenceCache::with_fetcher(fetcher, signing_key().verifying_key());

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        cache.refresh().await.unwrap();
        assert!(!cache.contains(&measurement, &host_data));
    }

    type Change<'a> = dyn Fn(&mut Value) + 'a;

    #[tokio::test]
    async fn a_standing_approval_ends_with_the_chip_the_release_or_the_whole_fleet() {
        let report = reviewed_report();
        let chip = hex::encode(report.chip_id);
        let revoke_chip = |document: &mut Value| {
            let identity = &mut document["attestation"]["machine_identity"];
            identity["active"]
                .as_array_mut()
                .unwrap()
                .retain(|entry| entry["chip_id"].as_str() != Some(chip.as_str()));
            identity["revoked"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({"type": "amd-sev-snp-chip-id", "chip_id": chip}));
        };
        let drop_chip = |document: &mut Value| {
            document["attestation"]["machine_identity"]["active"]
                .as_array_mut()
                .unwrap()
                .retain(|entry| entry["chip_id"].as_str() != Some(chip.as_str()));
        };
        let withdraw_fleet = |document: &mut Value| {
            document["attestation"]["machine_identity"]["active"] = Vec::<Value>::new().into();
        };
        let withdraw_release = |document: &mut Value| {
            let measurement = hex::encode(report.measurement);
            document["release_measurements"]
                .as_array_mut()
                .unwrap()
                .retain(|entry| entry["measurement"].as_str() != Some(measurement.as_str()));
        };
        let raise_floor = |document: &mut Value| {
            document["snp"]["tcb"]["snp"] = 255.into();
        };
        let changes: [(&str, &Change); 5] = [
            ("revoked chip", &revoke_chip),
            ("chip no longer active", &drop_chip),
            ("no active chip", &withdraw_fleet),
            ("withdrawn release", &withdraw_release),
            ("raised TCB floor", &raise_floor),
        ];
        for (name, change) in changes {
            let (cache, fetcher) = genuine_cache(vec![
                Ok(republished(17, |_| {})),
                Ok(republished(18, change)),
            ]);
            cache.ensure_snp(&report).await.unwrap();
            let approval = standing(&cache, &report);
            assert!(approval.holds(), "{name}: admitted before the update");
            cache.refresh().await.unwrap();
            assert!(!approval.holds(), "{name}: still approved after the update");
            assert_eq!(fetcher.calls(), 2, "{name}: holds() fetched");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_standing_approval_ends_when_the_document_goes_stale_or_expires() {
        let report = reviewed_report();
        let (cache, _) = genuine_cache(vec![Ok(republished(17, |document| {
            document.as_object_mut().unwrap().remove("not_after");
        }))]);
        cache.ensure_snp(&report).await.unwrap();
        let approval = standing(&cache, &report);
        tokio::time::advance(Duration::from_secs(599)).await;
        assert!(approval.holds());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!approval.holds());

        let fetcher = QueueFetch::new(vec![Ok(republished(17, |document| {
            document["not_after"] = "2026-12-02T00:05:00Z".into();
        }))]);
        let (clock, offset) = moving_clock("2026-12-02T00:00:00Z");
        let cache = ReferenceCache::with_parts(
            fetcher,
            signing_key().verifying_key(),
            DEFAULT_MAX_STALENESS,
            clock,
        );
        cache.ensure_snp(&report).await.unwrap();
        let approval = standing(&cache, &report);
        offset.store(299, Ordering::SeqCst);
        assert!(approval.holds());
        offset.store(300, Ordering::SeqCst);
        assert!(!approval.holds());
    }

    #[tokio::test]
    async fn equal_version_equivocation_refuses_until_the_signed_head_returns() {
        let measurement = [0x13; 48];
        let other_measurement = [0x14; 48];
        let host_data = [0x15; 32];
        let first = signed_document(cache_document(4, vec![release(measurement, host_data)]));
        let equal = signed_document(cache_document(
            4,
            vec![release(other_measurement, host_data)],
        ));
        let older = signed_document(cache_document(
            3,
            vec![release(other_measurement, host_data)],
        ));
        let fetcher = QueueFetch::new(vec![Ok(first.clone()), Ok(equal), Ok(first), Ok(older)]);
        let cache = ReferenceCache::with_fetcher(fetcher, signing_key().verifying_key());

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        let error = cache.refresh().await.unwrap_err();
        assert!(
            format!("{error:#}").contains("conflicting signed digest"),
            "{error:#}"
        );
        assert!(!cache.contains(&measurement, &host_data));
        cache.refresh().await.unwrap();
        assert!(cache.contains(&measurement, &host_data));

        let error = cache.refresh().await.unwrap_err();
        assert!(
            format!("{error:#}").contains("below the highest version 4"),
            "{error:#}"
        );
        assert!(cache.contains(&measurement, &host_data));
    }

    #[tokio::test]
    async fn a_signature_failure_preserves_the_last_known_good_allowlist() {
        let measurement = [0x23; 48];
        let host_data = [0x24; 32];
        let first = signed_document(cache_document(1, vec![release(measurement, host_data)]));
        let forged_value = cache_document(2, vec![release([0x25; 48], host_data)]);
        let mut forged: serde_json::Value =
            serde_json::from_slice(&signed_document(forged_value)).unwrap();
        forged["release_measurements"][0]["host_data"] =
            serde_json::Value::from(hex::encode([0x26; 32]));
        let forged = serde_json::to_vec(&forged).unwrap();
        let fetcher = QueueFetch::new(vec![Ok(first), Ok(forged)]);
        let cache = ReferenceCache::with_fetcher(fetcher.clone(), signing_key().verifying_key());

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        let error = cache.refresh().await.unwrap_err();
        assert!(
            format!("{error:#}").contains("signature does not verify"),
            "{error:#}"
        );
        cache.ensure_member(&measurement, &host_data).await.unwrap();
        assert_eq!(fetcher.calls(), 2);
    }

    #[test]
    fn a_document_url_override_cannot_downgrade_transport_to_http() {
        let error = HttpsDocumentFetch::new("http://127.0.0.1:12345/document").unwrap_err();
        assert!(format!("{error:#}").contains("HTTPS"), "{error:#}");
    }

    #[test]
    fn signature_input_is_rfc8785_for_document_scalars_and_nested_fields() {
        let document = serde_json::json!({
            "version": 1,
            "z": null,
            "policy": {"debug_allowed": false, "migrate_ma_allowed": false},
            "release_measurements": [release([0x33; 48], [0x34; 32])],
        });
        let canonical = String::from_utf8(canonicalize(&document).unwrap()).unwrap();
        assert_eq!(
            canonical,
            format!(
                "{{\"policy\":{{\"debug_allowed\":false,\"migrate_ma_allowed\":false}},\"release_measurements\":[{{\"host_data\":\"{}\",\"image_ref\":\"example.invalid/synthetic@sha256:unused-for-admission\",\"measured_at\":\"2026-12-02T00:00:00Z\",\"measurement\":\"{}\",\"pods\":[]}}],\"version\":1,\"z\":null}}",
                hex::encode([0x34; 32]),
                hex::encode([0x33; 48]),
            )
        );
    }

    #[tokio::test]
    async fn no_last_known_good_document_fails_closed_when_the_fetch_fails() {
        let fetcher = QueueFetch::new(vec![Err(anyhow::anyhow!("synthetic network outage"))]);
        let cache = ReferenceCache::with_fetcher(fetcher, signing_key().verifying_key());

        let error = cache
            .ensure_member(&[0xa1; 48], &[0xb1; 32])
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("synthetic network outage"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn the_version_11_current_and_previous_layout_is_rejected() {
        let measurement = [0x31; 48];
        let current_host_data = [0x41; 32];
        let previous_host_data = [0x51; 32];
        let document = signed_document(serde_json::json!({
            "schema": "kubetee.tee-measurements/1",
            "version": 11,
            "snp": {
                "launch_measurement": {"sha384": hex::encode(measurement)},
                "host_data": {
                    "sha384_uncompressed_initdata_toml_prefix32": hex::encode(current_host_data),
                },
            },
            "previous": {
                "host_data": {
                    "sha384_uncompressed_initdata_toml_prefix32": hex::encode(previous_host_data),
                },
            },
        }));
        let fetcher = QueueFetch::new(vec![Ok(document)]);
        let cache = ReferenceCache::with_fetcher(fetcher.clone(), signing_key().verifying_key());
        assert!(cache
            .ensure_member(&measurement, &previous_host_data)
            .await
            .is_err());
        assert_eq!(fetcher.calls(), 1);
    }

    #[tokio::test]
    async fn a_valid_release_entry_admits_its_exact_measurement_and_host_data() {
        let measurement = [0x11; 48];
        let host_data = [0x22; 32];
        let document = signed_document(cache_document(1, vec![release(measurement, host_data)]));
        let fetcher = QueueFetch::new(vec![Ok(document)]);
        let cache = ReferenceCache::with_fetcher(fetcher.clone(), signing_key().verifying_key());

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        assert_eq!(fetcher.calls(), 1);
        cache.ensure_member(&measurement, &host_data).await.unwrap();
        assert_eq!(fetcher.calls(), 1, "an admitted member uses the cache");
    }

    const PUBLIC_V17: &[u8] =
        include_bytes!("../../tests/fixtures/kubetee/snp/tee-measurements-v17.json");
    const PINNED_HEAD_DOCUMENT: &[u8] =
        include_bytes!("../../tests/fixtures/kubetee/snp/tee-measurements-v166.json");
    const SYNTHETIC_CHIP: &str =
        "6675475b98dd9dd7d495c3177cbd867aec663ff1f1a0df9333349d54bbcc166f9bd3fd64d195e8ef553f587f6339ce0de26117386b7f23b819fb8de832e37f3f";

    #[test]
    fn sourcing_guide_describes_the_initial_signed_head() {
        let guide = include_str!("../../../docs/sourcing.md");
        let version = INITIAL_SIGNED_HEAD.version;
        let digest = hex::encode(INITIAL_SIGNED_HEAD.digest.unwrap());
        assert!(guide.contains(&format!("supplier-signed version {version}")));
        assert!(guide.contains(&digest));
    }

    #[test]
    fn gm_release_allowlist_matches_production_entries_from_the_latest_fixture() {
        let signed =
            SignedDocument::authenticate(PINNED_HEAD_DOCUMENT, &[pinned_verifying_key().unwrap()])
                .unwrap();
        assert_eq!(signed.version, Some(INITIAL_SIGNED_HEAD.version));
        assert_eq!(signed.canonical_sha256, INITIAL_SIGNED_HEAD.digest.unwrap());
        let production: BTreeSet<_> = signed.document["release_measurements"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| {
                entry
                    .get("derivation")
                    .and_then(|derivation| derivation.get("kind"))
                    .and_then(Value::as_str)
                    == Some("production-initdata-from-staging-measurement")
            })
            .map(|entry| ReferenceMeasurement {
                measurement: decode_hex(entry.get("measurement"), "fixture measurement").unwrap(),
                host_data: decode_hex(entry.get("host_data"), "fixture host_data").unwrap(),
            })
            .collect();
        let reviewed: BTreeSet<_> = GM_APPROVED_RELEASES.into_iter().collect();

        assert_eq!(production.len(), GM_APPROVED_RELEASES.len());
        assert_eq!(reviewed, production);
    }

    fn strict_document() -> Value {
        serde_json::json!({
            "schema": "kubetee.tee-measurements/2",
            "version": 17,
            "status": "active",
            "role": "litellm",
            "tee": "snp",
            "runtime_class": "kata-qemu-snp-runtime-rs",
            "not_before": "2026-12-01T00:00:00Z",
            "not_after": "2026-12-03T00:00:00Z",
            "snp": {
                "policy": {
                    "debug_allowed": false,
                    "migrate_ma_allowed": false,
                    "smt_allowed": true,
                    "guest_abi_major": 0,
                    "guest_abi_minor": 0,
                    "guest_policy": "0x0000000000030000"
                },
                "tcb": {"bootloader": 12, "tee": 0, "snp": 30, "microcode": 88, "source": "synthetic-test-floor"}
            },
            "attestation": {
                "machine_identity": {
                    "schema": "kubetee.snp-instance-identities/1",
                    "policy": "required",
                    "active": [{"type": "amd-sev-snp-chip-id", "chip_id": SYNTHETIC_CHIP}],
                    "revoked": [],
                    "capture": {
                        "captured_at": "2026-12-01T00:00:00Z",
                        "report_sha256": format!("sha256:{}", "00".repeat(32)),
                        "source": "authenticated-snp-attestation-report"
                    }
                }
            },
            "release_measurements": [release([0x44; 48], [0x55; 32])]
        })
    }

    fn cache_document(version: u64, release_measurements: Vec<Value>) -> Value {
        let mut document = strict_document();
        document["not_after"] = "2099-01-01T00:00:00Z".into();
        document["version"] = version.into();
        document["release_measurements"] = release_measurements.into();
        document
    }

    #[test]
    fn root_document_floor_never_lowers_or_equivocates_with_the_compiled_floor() {
        let digest = [0x41; 32];
        let compiled_head = SignedHead {
            version: 10,
            digest: Some(digest),
        };
        let compiled = Some(compiled_head);
        assert_eq!(
            combine_floor(
                compiled,
                SignedHead {
                    version: 9,
                    digest: None
                }
            )
            .unwrap(),
            compiled_head
        );
        assert_eq!(
            combine_floor(
                compiled,
                SignedHead {
                    version: 11,
                    digest: None
                }
            )
            .unwrap(),
            SignedHead {
                version: 11,
                digest: None
            }
        );
        assert_eq!(
            combine_floor(
                compiled,
                SignedHead {
                    version: 10,
                    digest: Some(digest)
                }
            )
            .unwrap(),
            SignedHead {
                version: 10,
                digest: Some(digest)
            }
        );
        assert!(combine_floor(
            compiled,
            SignedHead {
                version: 10,
                digest: Some([0x42; 32])
            }
        )
        .is_err());
    }

    #[test]
    fn a_future_release_first_seen_time_is_refused() {
        let mut document = cache_document(1, vec![release([0x51; 48], [0x52; 32])]);
        document["release_measurements"][0]["measured_at"] = "2026-12-02T00:00:01Z".into();
        let error = parse_strict(document).unwrap_err();
        assert!(format!("{error:#}").contains("first-seen time is in the future"));
    }

    #[tokio::test]
    async fn a_conflicting_document_cannot_replace_the_root_floor_digest_on_disk() {
        let state = StateDir::new();
        let signer = SigningKey::from_bytes(&[0x27; 32]);
        let mut document = public_value();
        document["not_after"] = "2099-01-01T00:00:00Z".into();
        let digest = sha2::Sha256::digest(canonicalize(&document).unwrap()).into();
        let bytes = signed_root(
            &signer,
            &[signing_key().verifying_key().to_bytes()],
            GM_APPROVED_RELEASES[0],
            digest,
        );
        let roots = Arc::new(
            crate::tee_root::Reader::with_parts(
                "kubetee",
                "testnet",
                Arc::new(RootQueueFetch(Mutex::new(Some(bytes)))),
                vec![signer.verifying_key()],
                None,
                Arc::new(|| 1_800_000_000),
            )
            .unwrap(),
        );
        roots.kubetee_block().await.unwrap().unwrap();
        let start = || {
            ReferenceCache::with_settings(
                QueueFetch::new(vec![]),
                signing_key().verifying_key(),
                Settings {
                    state_dir: Some(state.0.clone()),
                    roots: Some(roots.clone()),
                    ..Settings::default()
                },
                Arc::new(|| chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap()),
            )
        };
        let cache = start();
        let wrong = signed_document(cache_document(17, vec![]));
        assert!(cache.publish_for_test(&wrong).await.is_err());
        assert!(!cache.approval(&reviewed_report()).holds());
        drop(cache);

        let restarted = start();
        restarted
            .publish_for_test(&signed_document(document.clone()))
            .await
            .unwrap();
        assert!(restarted.approval(&reviewed_report()).holds());
        assert_eq!(state.digest(), Some(hex::encode(digest)));

        document["version"] = 18.into();
        restarted
            .publish_for_test(&signed_document(document))
            .await
            .unwrap();
        assert!(restarted.publish_for_test(&wrong).await.is_err());
        assert!(restarted.approval(&reviewed_report()).holds());
    }

    #[test]
    fn kubetee_lease_value_and_scope_bind_the_exact_release_pair() {
        let pair = ReferenceMeasurement {
            measurement: [0xab; 48],
            host_data: [0xcd; 32],
        };
        let value = kubetee_lease_value(&pair);
        let preimage = format!(
            "{}:{}",
            hex::encode(pair.measurement),
            hex::encode(pair.host_data)
        );
        assert_eq!(
            value,
            hex::encode(sha2::Sha256::digest(preimage.as_bytes()))
        );
        let scope = serde_json::json!({
            "measurement": hex::encode(pair.measurement),
            "host_data": hex::encode(pair.host_data),
        });
        verify_kubetee_lease_scope(scope.clone(), &value, pair).unwrap();
        let other_value = kubetee_lease_value(&ReferenceMeasurement {
            host_data: [0x63; 32],
            ..pair
        });
        assert!(verify_kubetee_lease_scope(scope.clone(), &other_value, pair).is_err());
        let mut changed_scope = scope;
        changed_scope["measurement"] = hex::encode([0x64; 48]).into();
        assert!(verify_kubetee_lease_scope(changed_scope, &value, pair).is_err());

        let mut extra_field = serde_json::json!({
            "measurement": hex::encode(pair.measurement),
            "host_data": hex::encode(pair.host_data),
            "extra": true,
        });
        assert!(verify_kubetee_lease_scope(extra_field.take(), &value, pair).is_err());

        let mut uppercase = serde_json::json!({
            "measurement": hex::encode(pair.measurement).to_uppercase(),
            "host_data": hex::encode(pair.host_data),
        });
        assert!(verify_kubetee_lease_scope(uppercase.take(), &value, pair).is_err());
    }

    #[test]
    fn the_provider_denylist_vetoes_a_root_release_pair() {
        let pair = GM_APPROVED_RELEASES[0];
        let value = kubetee_lease_value(&pair);
        let denied = BTreeSet::from([(KUBETEE_LEASE_KIND.to_owned(), value.clone())]);
        assert!(check_kubetee_denylist(&denied, &value).is_err());
        assert!(check_kubetee_denylist(&Denylist::new(), &value).is_ok());
    }

    #[test]
    fn a_leased_pair_needs_a_root_release_measurement_and_signed_membership() {
        let root_pair = GM_APPROVED_RELEASES[0];
        let leased_pair = GM_APPROVED_RELEASES[1];
        assert_eq!(root_pair.measurement, leased_pair.measurement);
        assert_ne!(root_pair.host_data, leased_pair.host_data);
        let policy = AdmissionPolicy {
            document_keys: vec![signing_key().verifying_key()],
            floor: None,
            releases: BTreeSet::from([root_pair]),
            root_expires: None,
        };

        let document = parse_strict(public_value()).unwrap();
        let mut report = reviewed_report();
        report.host_data = leased_pair.host_data;
        report.report.host_data = leased_pair.host_data;
        let candidate = SnpAdmissionCandidate::from(&report);
        assert!(document
            .admits_with_policy(&candidate, &policy, false)
            .is_err());
        assert!(document
            .admits_with_policy(&candidate, &policy, true)
            .is_err());
        let policy = AdmissionPolicy {
            root_expires: Some(1_800_000_000),
            ..policy
        };
        document
            .admits_with_policy(&candidate, &policy, true)
            .unwrap();

        let unknown = ReferenceMeasurement {
            measurement: [0x73; 48],
            host_data: leased_pair.host_data,
        };
        let mut unknown_document = public_value();
        unknown_document["release_measurements"]
            .as_array_mut()
            .unwrap()
            .push(release(unknown.measurement, unknown.host_data));
        let unknown_document = parse_strict(unknown_document).unwrap();
        report.measurement = unknown.measurement;
        report.report.measurement = unknown.measurement;
        let unknown_candidate = SnpAdmissionCandidate::from(&report);
        assert!(unknown_document
            .admits_with_policy(&unknown_candidate, &policy, true)
            .is_err());
    }

    #[tokio::test]
    async fn cached_admission_respects_the_signed_document_start_after_a_clock_change() {
        let (clock, offset) = moving_clock("2026-12-02T00:01:00Z");
        let mut document = public_value();
        document["not_before"] = clock().to_rfc3339().into();
        let cache = ReferenceCache::with_parts(
            QueueFetch::new(vec![]),
            signing_key().verifying_key(),
            DEFAULT_MAX_STALENESS,
            clock.clone(),
        );
        cache
            .publish_for_test(&signed_document(document))
            .await
            .unwrap();
        let report = reviewed_report();
        let approval = cache.approval(&report);
        assert!(approval.holds());
        offset.store(-1, Ordering::SeqCst);
        assert!(!approval.holds());
        assert!(cache.appraise_at(&report, clock()).is_err());
    }

    #[tokio::test]
    async fn cached_signed_releases_require_their_measurement_time_to_have_arrived() {
        let seconds = Arc::new(AtomicI64::new(1_800_000_000));
        let clock = seconds.clone();
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![]),
            signing_key().verifying_key(),
            Settings::default(),
            Arc::new(move || {
                chrono::DateTime::from_timestamp(clock.load(Ordering::SeqCst), 0).unwrap()
            }),
        );
        let mut document = public_value();
        document["not_after"] = "2099-01-01T00:00:00Z".into();
        document["release_measurements"][0]["measured_at"] = "2027-01-15T08:00:00Z".into();
        cache
            .publish_for_test(&signed_document(document))
            .await
            .unwrap();
        let approval = cache.approval(&reviewed_report());
        assert!(approval.holds());
        seconds.store(1_799_999_999, Ordering::SeqCst);
        assert!(!approval.holds());
    }

    #[tokio::test]
    async fn a_future_release_does_not_discard_other_signed_measurement_dates() {
        let pair = GM_APPROVED_RELEASES[0];
        let leases = Arc::new(granting_client(pair, Arc::default()).await);
        let now = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![]),
            signing_key().verifying_key(),
            Settings {
                leases: Some(leases.clone()),
                ..Settings::default()
            },
            Arc::new(move || now),
        );
        let mut document = cache_document(
            1,
            vec![
                release(pair.measurement, pair.host_data),
                release(pair.measurement, [0x55; 32]),
            ],
        );
        document["release_measurements"][1]["measured_at"] = "2098-01-01T00:00:00Z".into();
        assert!(cache
            .publish_for_test(&signed_document(document.clone()))
            .await
            .is_err());
        document["version"] = 2.into();
        document["release_measurements"][0]["measured_at"] = now.to_rfc3339().into();
        document["release_measurements"][1]["measured_at"] = now.to_rfc3339().into();
        cache
            .publish_for_test(&signed_document(document))
            .await
            .unwrap();
        assert!(!leases.within_window(
            KUBETEE_LEASE_KIND,
            &kubetee_lease_value(&pair),
            1_800_000_000
        ));
    }

    #[tokio::test]
    async fn a_failed_document_write_keeps_the_first_release_date() {
        let state = StateDir::new();
        let missing = state.0.join("absent");
        let leases = Arc::new(
            crate::near_verify::lease::tests::lease_client_for_provider(
                "kubetee",
                || async { "" },
                Value::Null,
            )
            .await,
        );
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![]),
            signing_key().verifying_key(),
            Settings {
                state_dir: Some(missing.clone()),
                leases: Some(leases.clone()),
                ..Settings::default()
            },
            system_clock(),
        );
        assert!(cache.publish_for_test(&state_document(1)).await.is_err());
        std::fs::create_dir(missing).unwrap();
        let mut later = release(STATE_MEASUREMENT, STATE_HOST_DATA);
        later["measured_at"] = "2026-12-12T00:00:00Z".into();
        cache
            .publish_for_test(&signed_document(cache_document(2, vec![later])))
            .await
            .unwrap();
        let value = kubetee_lease_value(&ReferenceMeasurement {
            measurement: STATE_MEASUREMENT,
            host_data: STATE_HOST_DATA,
        });
        let first = leases.first_seen(KUBETEE_LEASE_KIND, &value).unwrap();
        assert_eq!(
            first,
            "2026-12-02T00:00:00Z"
                .parse::<chrono::DateTime<chrono::Utc>>()
                .unwrap()
                .timestamp()
                .cast_unsigned()
        );
    }

    async fn granting_client(pair: ReferenceMeasurement, hits: Arc<AtomicUsize>) -> LeaseClient {
        crate::near_verify::lease::tests::lease_client_for_provider(
            "kubetee",
            move || async move {
                hits.fetch_add(1, Ordering::SeqCst);
                axum::Json(serde_json::json!({
                    "version": 1, "provider": "kubetee", "kind": KUBETEE_LEASE_KIND,
                    "value": kubetee_lease_value(&pair),
                    "scope": {
                        "measurement": hex::encode(pair.measurement),
                        "host_data": hex::encode(pair.host_data),
                    },
                    "expires_at": "2099-01-01T00:00:00Z",
                }))
            },
            serde_json::json!({
                "version": 1, "provider": "kubetee",
                "generated_at": "2026-12-01T00:00:00Z", "entries": [],
            }),
        )
        .await
    }

    #[tokio::test]
    async fn a_clock_change_after_the_lease_read_cannot_extend_approval() {
        let pair = GM_APPROVED_RELEASES[0];
        let value = kubetee_lease_value(&pair);
        let read_at = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let client = granting_client(pair, Arc::default()).await;
        client
            .record_releases(
                [(value.clone(), read_at - Duration::from_secs(120))],
                read_at,
            )
            .unwrap();
        let first = client.first_seen(KUBETEE_LEASE_KIND, &value).unwrap();
        let grant = client
            .lookup_identity(KUBETEE_LEASE_KIND, &value, first, || read_at)
            .await
            .unwrap()
            .unwrap();
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![]),
            signing_key().verifying_key(),
            Settings {
                leases: Some(Arc::new(client)),
                ..Settings::default()
            },
            Arc::new(move || read_at - Duration::from_secs(60)),
        );
        tokio::time::pause();
        cache
            .store_lease_deadline(pair, grant.until, grant.expires_at)
            .unwrap();
        assert!(cache.inner.lease_active(&pair));
        tokio::time::advance(Duration::from_secs(600)).await;
        assert!(!cache.inner.lease_active(&pair));
    }

    #[tokio::test]
    async fn leases_require_a_root_and_keep_the_first_document_date() {
        let pair = GM_APPROVED_RELEASES[1];
        let calls = Arc::new(AtomicUsize::new(0));
        let leases = granting_client(pair, calls.clone()).await;
        let root_key = SigningKey::from_bytes(&[0x27; 32]);
        let mut document = public_value();
        document["not_after"] = "2099-01-01T00:00:00Z".into();
        document["version"] = 18.into();
        document["release_measurements"][1]["measured_at"] = "2027-01-15T07:59:00Z".into();
        let bytes = signed_root(
            &root_key,
            &[signing_key().verifying_key().to_bytes()],
            GM_APPROVED_RELEASES[0],
            [0; 32],
        );
        let roots = Arc::new(
            crate::tee_root::Reader::with_parts(
                "kubetee",
                "testnet",
                Arc::new(RootQueueFetch(Mutex::new(Some(bytes)))),
                vec![root_key.verifying_key()],
                None,
                Arc::new(|| 1_800_000_000),
            )
            .unwrap(),
        );
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![]),
            signing_key().verifying_key(),
            Settings {
                roots: Some(roots.clone()),
                leases: Some(Arc::new(leases)),
                approved_releases: &[GM_APPROVED_RELEASES[0]],
                ..Settings::default()
            },
            Arc::new(|| chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap()),
        );
        let mut report = reviewed_report();
        report.host_data = pair.host_data;
        report.report.host_data = pair.host_data;
        cache
            .publish_for_test(&signed_document(document.clone()))
            .await
            .unwrap();
        let before = cache.ensure_snp(&report).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(before.is_err());
        roots.kubetee_block().await.unwrap();
        cache.ensure_snp(&report).await.unwrap();
        let approval = cache.approval(&report);
        assert!(approval.holds());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        for (version, date) in [(19, "2026-12-01T00:00:00Z"), (20, "2027-01-15T07:59:30Z")] {
            document["version"] = version.into();
            document["release_measurements"][1]["measured_at"] = date.into();
            cache
                .publish_for_test(&signed_document(document.clone()))
                .await
                .unwrap();
            assert!(!approval.holds());
            assert!(cache.ensure_snp(&report).await.is_err());
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn any_usable_document_key_in_the_root_can_authenticate_the_document() {
        let key = SigningKey::from_bytes(&[0x27; 32]);
        let signer = signing_key();
        let pair = GM_APPROVED_RELEASES[0];
        let invalid = (0..=255u8)
            .map(|n| [n; 32])
            .find(|k| VerifyingKey::from_bytes(k).is_err())
            .unwrap();
        let mut keys = [invalid, signer.verifying_key().to_bytes()];
        keys.sort_unstable();
        let bytes = signed_root(&key, &keys, pair, [0; 32]);
        let roots = Arc::new(
            crate::tee_root::Reader::with_parts(
                "kubetee",
                "testnet",
                Arc::new(RootQueueFetch(Mutex::new(Some(bytes)))),
                vec![key.verifying_key()],
                None,
                Arc::new(|| 1_800_000_000),
            )
            .unwrap(),
        );
        roots.kubetee_block().await.unwrap().unwrap();
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![]),
            key.verifying_key(),
            Settings {
                roots: Some(roots),
                ..Settings::default()
            },
            Arc::new(|| chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap()),
        );
        cache.publish_for_test(&state_document(18)).await.unwrap();
    }

    #[tokio::test]
    async fn a_verified_root_replaces_compiled_releases_and_expiry_refuses_admission() {
        let root_signer = SigningKey::from_bytes(&[0x6b; 32]);
        let document_signer = SigningKey::from_bytes(&[0x7c; 32]);
        let mut candidate_report = reviewed_report();
        let pair = GM_APPROVED_RELEASES[0];
        let mut document = public_value();
        document["not_after"] = "2099-01-01T00:00:00Z".into();
        let document_digest: [u8; 32] =
            sha2::Sha256::digest(canonicalize(&document).unwrap()).into();
        let root_bytes = signed_root(
            &root_signer,
            &[document_signer.verifying_key().to_bytes()],
            pair,
            document_digest,
        );
        let seconds = Arc::new(AtomicI64::new(0));
        let root_seconds = Arc::clone(&seconds);
        let roots = Arc::new(
            crate::tee_root::Reader::with_parts(
                "kubetee",
                "testnet",
                Arc::new(RootQueueFetch(Mutex::new(Some(root_bytes)))),
                vec![root_signer.verifying_key()],
                None,
                Arc::new(move || {
                    u64::try_from(1_800_000_000_i64 + root_seconds.load(Ordering::SeqCst)).unwrap()
                }),
            )
            .unwrap(),
        );
        let clock_seconds = Arc::clone(&seconds);
        let clock: Clock = Arc::new(move || {
            chrono::DateTime::from_timestamp(
                1_800_000_000_i64 + clock_seconds.load(Ordering::SeqCst),
                0,
            )
            .unwrap()
        });
        let cache = ReferenceCache::with_settings(
            QueueFetch::new(vec![]),
            signing_key().verifying_key(),
            Settings {
                roots: Some(Arc::clone(&roots)),
                ..Settings::default()
            },
            clock.clone(),
        );
        let now = clock();
        let compiled = cache.inner.admission_policy_at(now).unwrap();
        assert_eq!(compiled.releases.len(), GM_APPROVED_RELEASES.len());
        assert_eq!(compiled.document_keys, vec![signing_key().verifying_key()]);

        let signed_compiled = signed_document(document.clone());
        cache.publish_for_test(&signed_compiled).await.unwrap();
        let chip_id = document["attestation"]["machine_identity"]["active"][0]["chip_id"]
            .as_str()
            .unwrap();
        candidate_report.chip_id =
            decode_hex::<64>(Some(&Value::String(chip_id.to_owned())), "chip_id").unwrap();
        let compiled_candidate = SnpAdmissionCandidate::from(&candidate_report);
        cache
            .inner
            .with_fresh_policy(now, |cached, policy| {
                ReferenceInner::authorize_candidate(cached, policy, &compiled_candidate, now)
            })
            .unwrap();

        roots.kubetee_block().await.unwrap();
        let root_policy = cache.inner.admission_policy_at(now).unwrap();
        assert_eq!(root_policy.releases.len(), 1);
        assert!(root_policy.releases.contains(&pair));
        assert!(!root_policy.releases.contains(&GM_APPROVED_RELEASES[1]));
        assert_eq!(
            root_policy.document_keys,
            vec![document_signer.verifying_key()]
        );
        assert!(cache
            .inner
            .with_fresh_policy(now, |cached, policy| {
                ReferenceInner::authorize_candidate(cached, policy, &compiled_candidate, now)
            })
            .is_err());

        let root_signed_document = signed_document_with(&document_signer, &mut document);
        cache.publish_for_test(&root_signed_document).await.unwrap();
        let root_candidate = SnpAdmissionCandidate::from(&candidate_report);
        cache.admit_cached_snp(&root_candidate).unwrap();
        let mut unlisted_report = candidate_report.clone();
        unlisted_report.host_data = GM_APPROVED_RELEASES[1].host_data;
        unlisted_report.report.host_data = GM_APPROVED_RELEASES[1].host_data;
        assert!(cache
            .admit_cached_snp(&SnpAdmissionCandidate::from(&unlisted_report))
            .is_err());
        let mut unknown_report = candidate_report;
        unknown_report.measurement = [0x7d; 48];
        unknown_report.report.measurement = [0x7d; 48];
        assert!(cache
            .admit_cached_snp(&SnpAdmissionCandidate::from(&unknown_report))
            .is_err());

        seconds.store(30 * 24 * 60 * 60, Ordering::SeqCst);
        assert!(cache.inner.admission_policy_at(clock()).is_err());
        assert!(cache.admit_cached_snp(&root_candidate).is_err());
    }

    fn parse_strict(document: Value) -> Result<AuthenticatedDocument> {
        AuthenticatedDocument::parse_at(
            &signed_document(document),
            &signing_key().verifying_key(),
            "2026-12-02T00:00:00Z".parse().unwrap(),
            &GM_APPROVED_RELEASES,
        )
    }

    #[test]
    fn the_genuine_public_v17_document_passes_strict_authentication_and_policy_parsing() {
        let document = AuthenticatedDocument::parse_at(
            PUBLIC_V17,
            &pinned_verifying_key().unwrap(),
            "2026-12-18T23:59:59Z".parse().unwrap(),
            &GM_APPROVED_RELEASES,
        )
        .unwrap();
        assert_eq!(document.version, 17);
        assert_eq!(document.measurements.len(), 3);
        assert_eq!(document.policy.raw, 0x30000);
        assert!(!document.policy.debug_allowed);
        assert!(!document.policy.migrate_ma_allowed);
        assert!(document.policy.smt_allowed);
        assert_eq!(document.tcb.bootloader, 12);
        assert_eq!(document.tcb.tee, 0);
        assert_eq!(document.tcb.snp, 30);
        assert_eq!(document.tcb.microcode, 88);
        assert_eq!(document.machine_identities.active.len(), 3);
        assert!(document.machine_identities.revoked.is_empty());
    }

    #[test]
    fn strict_documents_reject_invalid_metadata_validity_numbers_and_legacy_fallback() {
        let cases: Vec<(Value, &str)> = [
            ("schema", "kubetee.tee-measurements/1"),
            ("status", "retired"),
            ("role", "other"),
            ("tee", "tdx"),
            ("runtime_class", "kata-qemu-tdx-runtime-rs"),
        ]
        .into_iter()
        .map(|(field, value)| {
            let mut document = strict_document();
            document[field] = Value::from(value);
            (document, field)
        })
        .collect();
        for (document, field) in cases {
            assert!(parse_strict(document).is_err(), "accepted invalid {field}");
        }
        for (field, value) in [
            ("version", Value::from("17")),
            ("not_before", Value::from(7)),
            ("not_after", Value::from(7)),
        ] {
            let mut document = strict_document();
            document[field] = value;
            assert!(parse_strict(document).is_err(), "accepted invalid {field}");
        }
        let mut future = strict_document();
        future["not_before"] = Value::from("2026-12-02T00:00:01Z");
        assert!(parse_strict(future).is_err());
        let mut equal_expiry = strict_document();
        equal_expiry["not_after"] = Value::from("2026-12-02T00:00:00Z");
        assert!(parse_strict(equal_expiry).is_err());

        let legacy = serde_json::json!({
            "version": 11,
            "snp": {
                "launch_measurement": {"sha384": hex::encode([0x44; 48])},
                "host_data": {"sha384_uncompressed_initdata_toml_prefix32": hex::encode([0x55; 32])}
            },
            "previous": {"host_data": {"sha384_uncompressed_initdata_toml_prefix32": hex::encode([0x56; 32])}}
        });
        assert!(
            parse_strict(legacy).is_err(),
            "legacy previous admission survived"
        );
    }

    const LIVE_SNP: &str = include_str!("../../tests/fixtures/kubetee/snp/v2-snp-live.json");

    fn genuine_report() -> crate::kubetee_verify::evidence_snp::SnpMeasurements {
        captured_report(LIVE_SNP, "2026-12-02T00:00:00Z".parse().unwrap())
    }

    fn captured_report(capture: &str, now: chrono::DateTime<chrono::Utc>) -> SnpMeasurements {
        let root: Value = serde_json::from_str(capture).unwrap();
        let evidence =
            crate::kubetee_verify::evidence_snp::parse_snp(&root["evidence"]["snp"]).unwrap();
        crate::kubetee_verify::evidence_snp::verify_snp(
            &evidence,
            root["evidence"]["quote_report_data"].as_str().unwrap(),
            now,
        )
        .unwrap()
    }

    fn reviewed_report() -> crate::kubetee_verify::evidence_snp::SnpMeasurements {
        let mut report = genuine_report();
        let release = GM_APPROVED_RELEASES[0];
        report.measurement = release.measurement;
        report.host_data = release.host_data;
        report.report.measurement = release.measurement;
        report.report.host_data = release.host_data;
        report
    }

    fn public_value() -> Value {
        let mut value: Value = serde_json::from_slice(PUBLIC_V17).unwrap();
        value.as_object_mut().unwrap().remove("signature");
        value["release_measurements"] = GM_APPROVED_RELEASES
            .iter()
            .map(|pair| release(pair.measurement, pair.host_data))
            .collect::<Vec<_>>()
            .into();
        value
    }

    fn reviewed_document() -> AuthenticatedDocument {
        AuthenticatedDocument::parse_at(
            &signed_document(public_value()),
            &signing_key().verifying_key(),
            "2026-12-02T00:00:00Z".parse().unwrap(),
            &GM_APPROVED_RELEASES,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_denylist_change_during_document_refresh_applies_before_admission() {
        let mut cache = ReferenceCache::with_parts(
            QueueFetch::new(vec![Ok(signed_document(public_value()))]),
            signing_key().verifying_key(),
            DEFAULT_MAX_STALENESS,
            Arc::new(|| "2026-12-02T00:00:00Z".parse().unwrap()),
        );
        let value = kubetee_lease_value(&GM_APPROVED_RELEASES[0]);
        cache
            .deny_after_refresh(&GM_APPROVED_RELEASES[0])
            .await
            .unwrap();
        cache.refresh_denylist().await.unwrap();
        let guard = cache.inner.refresh.lock().await;
        let report = reviewed_report();
        let admission = cache.ensure_snp(&report);
        tokio::pin!(admission);
        assert!(futures_util::poll!(&mut admission).is_pending());
        let client = cache.inner.leases.as_ref().unwrap();
        client.expire_denylist_for_test().await;
        client.denylist().await.unwrap();
        assert!(client
            .cached_denylist()
            .unwrap()
            .contains(&(KUBETEE_LEASE_KIND.to_owned(), value)));
        drop(guard);
        let error = admission.await.unwrap_err();
        assert!(error.to_string().contains("denylist"), "{error:#}");
    }

    #[test]
    fn replay_reports_the_signed_document_refusal_before_the_compiled_set() {
        let mut report = reviewed_report();
        report.host_data = [0x19; 32];
        report.report.host_data = report.host_data;
        let error = reviewed_document().appraise_snp(&report).unwrap_err();
        assert!(
            error.to_string().contains("signed release allowlist"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn standing_snp_approval_retains_only_checkout_inputs() {
        let candidate = reviewed_report();
        let cache = ReferenceCache::from_signed_snapshot_for_test(
            &signed_document(public_value()),
            &signing_key().verifying_key(),
            Arc::new(|| "2026-12-02T00:00:00Z".parse().unwrap()),
        )
        .await
        .unwrap();
        let approval = SnpApproval {
            cache,
            candidate: SnpAdmissionCandidate::from(&candidate),
        };

        assert!(std::mem::size_of_val(&approval.candidate) <= 256);
        assert_eq!(approval.candidate.chip_id, candidate.chip_id);
        assert_eq!(approval.candidate.measurement, candidate.measurement);
        assert_eq!(approval.candidate.host_data, candidate.host_data);
        assert_eq!(approval.candidate.policy, candidate.report.policy);
        assert_eq!(approval.candidate.policy_raw, candidate.policy);
        assert_eq!(approval.candidate.current_tcb, candidate.current_tcb);
        assert_eq!(
            approval.candidate.reported_tcb,
            candidate.report.reported_tcb
        );
    }

    fn synthetic_public_document(value: Value) -> AuthenticatedDocument {
        AuthenticatedDocument::parse_at(
            &signed_document(value),
            &signing_key().verifying_key(),
            "2026-12-02T00:00:00Z".parse().unwrap(),
            &GM_APPROVED_RELEASES,
        )
        .unwrap()
    }

    #[test]
    fn the_pinned_head_document_admits_only_production_pairs() {
        let now = "2026-12-18T08:00:00Z".parse().unwrap();
        let document = AuthenticatedDocument::parse_at(
            PINNED_HEAD_DOCUMENT,
            &pinned_verifying_key().unwrap(),
            now,
            &GM_APPROVED_RELEASES,
        )
        .unwrap();
        let mut report = reviewed_report();
        report.chip_id = *document.machine_identities.active.iter().next().unwrap();
        let matched = document.appraise_snp(&report).unwrap();
        assert_eq!(matched.version, INITIAL_SIGNED_HEAD.version);
        assert_eq!(matched.document, PINNED_HEAD_DOCUMENT);
        assert_eq!(matched.measurement(), &report.measurement);
        assert_eq!(matched.host_data(), &report.host_data);
        assert_eq!(document.measurements.len(), 6);
        let mut admitted = BTreeSet::new();
        for pair in document.measurements.keys() {
            let candidate = SnpAdmissionCandidate {
                measurement: pair.measurement,
                host_data: pair.host_data,
                ..SnpAdmissionCandidate::from(&report)
            };
            match document.admits(&candidate) {
                Ok(release) => {
                    assert_eq!(release, pair);
                    admitted.insert(*release);
                }
                Err(error) => assert!(
                    error.to_string().contains("compiled release set"),
                    "{error:#}"
                ),
            }
        }
        assert_eq!(admitted, BTreeSet::from(GM_APPROVED_RELEASES));
    }

    #[test]
    fn a_supplier_signed_release_without_gm_approval_is_not_admitted() {
        let measurement = [0xa4; 48];
        let host_data = [0xb5; 32];
        let mut value = public_value();
        value["release_measurements"] = serde_json::json!([release(measurement, host_data)]);
        let document = synthetic_public_document(value);
        let mut report = genuine_report();
        report.measurement = measurement;
        report.host_data = host_data;
        report.report.measurement = measurement;
        report.report.host_data = host_data;

        assert!(
            document.appraise_snp(&report).is_err(),
            "a supplier-signed release without GM approval was admitted"
        );
    }

    #[test]
    fn machine_revocation_precedes_active_membership_and_a_release_pair_cannot_revive_it() {
        let other = "00".repeat(64);
        let live_chip = hex::encode(reviewed_report().chip_id);
        let mut revoked = public_value();
        revoked["attestation"]["machine_identity"]["active"] = serde_json::json!([
            {"type": "amd-sev-snp-chip-id", "chip_id": other}
        ]);
        revoked["attestation"]["machine_identity"]["revoked"] = serde_json::json!([
            {"type": "amd-sev-snp-chip-id", "chip_id": live_chip}
        ]);
        let error = synthetic_public_document(revoked)
            .appraise_snp(&reviewed_report())
            .unwrap_err();
        assert!(error.to_string().contains("revoked"), "{error:#}");

        let mut nonmember = public_value();
        nonmember["attestation"]["machine_identity"]["active"] = serde_json::json!([
            {"type": "amd-sev-snp-chip-id", "chip_id": "11".repeat(64)}
        ]);
        let error = synthetic_public_document(nonmember)
            .appraise_snp(&reviewed_report())
            .unwrap_err();
        assert!(error.to_string().contains("active"), "{error:#}");

        let mut no_pair = public_value();
        no_pair["release_measurements"][0]["measurement"] = "22".repeat(48).into();
        no_pair["release_measurements"]
            .as_array_mut()
            .unwrap()
            .truncate(1);
        let error = synthetic_public_document(no_pair)
            .appraise_snp(&reviewed_report())
            .unwrap_err();
        assert!(error.to_string().contains("release"), "{error:#}");
    }

    #[test]
    fn every_policy_component_and_the_exact_raw_guest_policy_are_compared() {
        let document = reviewed_document();
        let mutations: Vec<fn(&mut sev::firmware::guest::AttestationReport)> = vec![
            |report| report.policy.set_debug_allowed(true),
            |report| report.policy.set_migrate_ma_allowed(true),
            |report| report.policy.set_smt_allowed(false),
            |report| report.policy.set_abi_major(1),
            |report| report.policy.set_abi_minor(1),
        ];
        for (index, mutate) in mutations.into_iter().enumerate() {
            let mut report = reviewed_report();
            // Policy-only parsed report mutation after the hardware-positive
            // control; these are not represented as signed negative reports.
            mutate(&mut report.report);
            report.policy = u64::from_le_bytes(report.report.policy.to_bytes().unwrap());
            assert!(
                document.appraise_snp(&report).is_err(),
                "policy mutation {index} passed"
            );
        }
        let mut raw = public_value();
        raw["snp"]["policy"]["guest_policy"] = "0x0000000000030004".into();
        assert!(synthetic_public_document(raw)
            .appraise_snp(&reviewed_report())
            .is_err());
    }

    #[test]
    fn all_four_current_tcb_components_accept_higher_and_reject_lower_independently() {
        let cases: Vec<(&str, TcbMutation)> = vec![
            ("bootloader", |tcb, value| tcb.bootloader = Some(value)),
            ("tee", |tcb, value| tcb.tee = value),
            ("snp", |tcb, value| tcb.snp = value),
            ("microcode", |tcb, value| tcb.microcode = Some(value)),
        ];
        for (field, set) in cases {
            let baseline = match field {
                "bootloader" => 12,
                "tee" => 0,
                "snp" => 30,
                "microcode" => 88,
                _ => unreachable!(),
            };
            let document = if baseline == 0 {
                let mut value = public_value();
                value["snp"]["tcb"][field] = 1.into();
                synthetic_public_document(value)
            } else {
                reviewed_document()
            };
            let floor = baseline.max(1);
            for (value, accepted) in [(floor, true), (floor - 1, false), (floor + 1, true)] {
                let mut report = reviewed_report();
                if field == "tee" {
                    report.report.reported_tcb.tee = floor;
                }
                set(&mut report.report.current_tcb, value);
                report.current_tcb = report.report.current_tcb;
                let result = document.appraise_snp(&report);
                assert_eq!(result.is_ok(), accepted, "{field}={value}: {result:?}");
            }
        }
        for field in ["bootloader", "microcode"] {
            let mut report = reviewed_report();
            if field == "bootloader" {
                report.report.current_tcb.bootloader = None;
            } else {
                report.report.current_tcb.microcode = None;
            }
            report.current_tcb = report.report.current_tcb;
            assert!(
                reviewed_document().appraise_snp(&report).is_err(),
                "missing {field} passed"
            );
        }
    }

    #[test]
    fn all_four_reported_tcb_components_must_meet_the_signed_floor() {
        let cases: Vec<(&str, TcbMutation)> = vec![
            ("bootloader", |tcb, value| tcb.bootloader = Some(value)),
            ("tee", |tcb, value| tcb.tee = value),
            ("snp", |tcb, value| tcb.snp = value),
            ("microcode", |tcb, value| tcb.microcode = Some(value)),
        ];
        for (field, set) in cases {
            let baseline = match field {
                "bootloader" => 12,
                "tee" => 0,
                "snp" => 30,
                "microcode" => 88,
                _ => unreachable!(),
            };
            let document = if baseline == 0 {
                let mut value = public_value();
                value["snp"]["tcb"][field] = 1.into();
                synthetic_public_document(value)
            } else {
                reviewed_document()
            };
            let floor = baseline.max(1);
            for (value, accepted) in [(floor, true), (floor - 1, false), (floor + 1, true)] {
                let mut report = reviewed_report();
                if field == "tee" {
                    report.report.current_tcb.tee = floor;
                    report.current_tcb.tee = floor;
                }
                set(&mut report.report.reported_tcb, value);
                let result = document.appraise_snp(&report);
                assert_eq!(result.is_ok(), accepted, "reported_tcb.{field}={value}");
            }
        }
        for field in ["bootloader", "microcode"] {
            let mut report = reviewed_report();
            if field == "bootloader" {
                report.report.reported_tcb.bootloader = None;
            } else {
                report.report.reported_tcb.microcode = None;
            }
            let error = reviewed_document().appraise_snp(&report).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("reported_tcb has no {field}")),
                "{error:#}"
            );
        }
    }

    #[test]
    fn original_document_number_lexemes_have_one_safe_integer_class() {
        for accepted in ["0", "17", "9007199254740991"] {
            validate_document_number_lexemes(format!("{{\"number\":{accepted}}}").as_bytes())
                .unwrap();
        }
        for rejected in [
            "-0",
            "-1",
            "0.0",
            "1.0",
            "1e0",
            "2e3",
            "1.5",
            "9007199254740992",
            "18446744073709551615",
        ] {
            assert!(
                validate_document_number_lexemes(format!("{{\"number\":{rejected}}}").as_bytes())
                    .is_err(),
                "{rejected} was accepted"
            );
        }
        // Strings never enter the numeric input class; duplicate members are
        // rejected at the duplicate-free JSON parser before canonicalization.
        assert!(AuthenticatedDocument::parse_at(
            br#"{"version":1,"version":2}"#,
            &signing_key().verifying_key(),
            "2026-12-02T00:00:00Z".parse().unwrap(),
            &GM_APPROVED_RELEASES,
        )
        .is_err());
    }

    #[test]
    fn canonical_document_numbers_stay_in_the_explicit_integer_class() {
        for number in [
            serde_json::Number::from_f64(-0.0).unwrap(),
            serde_json::Number::from_f64(1.5).unwrap(),
            serde_json::Number::from_f64(1e30).unwrap(),
        ] {
            assert!(canonicalize(&Value::Number(number)).is_err());
        }
        assert_eq!(
            canonicalize(&serde_json::json!({"small": 0, "large": 9_007_199_254_740_991_u64}))
                .unwrap(),
            br#"{"large":9007199254740991,"small":0}"#
        );
    }

    #[test]
    fn machine_identity_and_policy_types_cardinality_and_duplicates_are_strict() {
        let mutations: Vec<ValueMutation> = vec![
            Box::new(|d| d["attestation"]["machine_identity"]["schema"] = Value::Null),
            Box::new(|d| d["attestation"]["machine_identity"]["policy"] = "optional".into()),
            Box::new(|d| d["attestation"]["machine_identity"]["revoked"] = Value::Null),
            Box::new(|d| {
                d["attestation"]["machine_identity"]["active"][0]["chip_id"] =
                    SYNTHETIC_CHIP.to_uppercase().into();
            }),
            Box::new(|d| {
                d["attestation"]["machine_identity"]["active"][0]["chip_id"] =
                    "00".repeat(32).into();
            }),
            Box::new(|d| {
                d["attestation"]["machine_identity"]["active"][0]["type"] = "pod-name".into();
            }),
            Box::new(|d| d["snp"]["policy"]["guest_policy"] = 196_608.into()),
            Box::new(|d| d["snp"]["policy"]["debug_allowed"] = 0.into()),
            Box::new(|d| d["snp"]["tcb"]["microcode"] = "88".into()),
            Box::new(|d| {
                d["snp"]["tcb"].as_object_mut().unwrap().remove("snp");
            }),
            Box::new(|d| {
                let duplicate = d["attestation"]["machine_identity"]["active"][0].clone();
                d["attestation"]["machine_identity"]["active"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }),
            Box::new(|d| {
                let duplicate = d["attestation"]["machine_identity"]["active"][0].clone();
                d["attestation"]["machine_identity"]["revoked"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }),
        ];
        for (index, mutate) in mutations.into_iter().enumerate() {
            let mut document = strict_document();
            mutate(&mut document);
            assert!(
                parse_strict(document).is_err(),
                "mutation {index} was accepted"
            );
        }
    }
}
