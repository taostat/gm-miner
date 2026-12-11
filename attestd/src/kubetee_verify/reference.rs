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
//!   One that fails validation acts by its [`Effect`]: this verifier's
//!   document with refused content stops all admissions at once and raises
//!   the high-water mark; this verifier's expired document stops them in
//!   this process only; a document for another schema, role, TEE or runtime
//!   class, one that has not started, or one refused by a local setting
//!   changes nothing. Neither does one whose signature does not verify. Where
//!   nothing changes, only the staleness bound applies.
//! - the version high-water mark. Within a process a lower version never
//!   replaces a higher one. With [`STATE_DIR_ENV`] set the mark is also kept
//!   on disk, so a restart cannot be served an older signed document. That
//!   does not cover a host with no state yet (a first run, or a wiped state
//!   directory): it adopts the first signed version it is served.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::StreamExt as _;
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use sev::parser::ByteParser;
use sha2::Digest as _;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::warn;

use crate::attested_pool::Approval;
use crate::kubetee_verify::evidence_snp::SnpMeasurements;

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
/// Directory for the persisted version high-water mark. Unset keeps the mark
/// in memory only. When set it must be an absolute path to an existing,
/// writable directory on storage that survives a restart.
pub const STATE_DIR_ENV: &str = "KUBETEE_TEE_MEASUREMENTS_STATE_DIR";
/// The high-water mark file inside [`STATE_DIR_ENV`]: the version in decimal.
pub const STATE_FILE: &str = "tee-measurements-version";
/// `true` refuses every document without a `not_after`. Default `false`.
pub const REQUIRE_NOT_AFTER_ENV: &str = "KUBETEE_TEE_MEASUREMENTS_REQUIRE_NOT_AFTER";

/// The wall clock every validity deadline is read against.
pub(crate) type Clock = Arc<dyn Fn() -> chrono::DateTime<chrono::Utc> + Send + Sync>;

pub(crate) fn system_clock() -> Clock {
    Arc::new(chrono::Utc::now)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReferenceMeasurement {
    measurement: [u8; 48],
    host_data: [u8; 32],
}

/// The exact authenticated snapshot that admitted one release and machine.
/// Retaining original signed bytes supports offline replay without asserting
/// that a later processor revocation state is still current.
#[derive(Clone, Debug)]
pub struct ReferenceMatch {
    pub version: u64,
    pub document: Vec<u8>,
    pub canonical: Vec<u8>,
    pub canonical_sha256: [u8; 32],
    measurement: ReferenceMeasurement,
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

#[derive(Clone, Debug)]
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
    not_after: Option<chrono::DateTime<chrono::Utc>>,
    canonical: Vec<u8>,
    original: Vec<u8>,
    measurements: std::collections::BTreeSet<ReferenceMeasurement>,
    machine_identities: MachineIdentities,
    policy: SnpPolicy,
    tcb: SnpTcbFloor,
}

fn exact_keys<'a>(
    value: &'a Value,
    expected: &[&str],
    name: &str,
) -> Result<&'a serde_json::Map<String, Value>> {
    let object = value
        .as_object()
        .with_context(|| format!("{name} is not an object"))?;
    ensure!(
        object.len() == expected.len() && expected.iter().all(|key| object.contains_key(*key)),
        "{name} does not have exactly the required fields"
    );
    Ok(object)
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

fn document_policy(document: &Value) -> Result<(SnpPolicy, SnpTcbFloor)> {
    let snp = document
        .get("snp")
        .context("KubeTEE measurement document has no snp object")?;
    let policy_node = exact_keys(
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
    let tcb_node = exact_keys(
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
    let identity = exact_keys(
        identity_value,
        &["schema", "policy", "active", "revoked", "capture"],
        "attestation.machine_identity",
    )?;
    let capture = exact_keys(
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
            let entry = exact_keys(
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
    canonical: Vec<u8>,
    original: Vec<u8>,
}

impl SignedDocument {
    fn authenticate(bytes: &[u8], verifying_key: &VerifyingKey) -> Result<Self> {
        validate_document_number_lexemes(bytes)?;
        let mut document = crate::strict_json::parse_unique_json(bytes)
            .context("parse KubeTEE measurement document as duplicate-free JSON")?;
        let canonical = authenticated_canonical(&mut document, verifying_key)?;
        Ok(Self {
            version: document
                .get("version")
                .and_then(Value::as_u64)
                .filter(|version| *version > 0),
            document,
            canonical,
            original: bytes.to_vec(),
        })
    }
}

/// What a signed document that failed validation does to the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Effect {
    /// Nothing: it is not this verifier's document, it has not started, or a
    /// local setting refuses it.
    Ignored,
    /// It is this verifier's document and is expired. When newer than the
    /// cached one it stops admissions in this process; an expiry is read
    /// against the wall clock, so it is not recorded on disk.
    Superseded,
    /// It is this verifier's document and its content is refused whatever
    /// the time or settings. When newer than the cached one it stops
    /// admissions and raises the version high-water mark.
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

    fn superseded(error: anyhow::Error) -> Self {
        Self {
            effect: Effect::Superseded,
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
    ) -> Result<Self> {
        Self::validate(SignedDocument::authenticate(bytes, verifying_key)?, now)
            .map_err(|rejected| rejected.error)
    }

    /// Every check on a document whose signature already verified. A
    /// rejection says what it means for the document already in force.
    fn validate(
        signed: SignedDocument,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Self, Rejected> {
        let SignedDocument {
            document,
            canonical,
            original,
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
        let validated =
            Self::content(&document, canonical, original).map_err(Rejected::withdrawn)?;
        ensure_unexpired(validated.not_after, now).map_err(Rejected::superseded)?;
        Ok(validated)
    }

    /// The checks that do not depend on the clock or on local settings.
    fn content(document: &Value, canonical: Vec<u8>, original: Vec<u8>) -> Result<Self> {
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
        let (policy, tcb) = document_policy(document)?;
        let machine_identities = document_machine_identities(document)?;

        let entries = document
            .get("release_measurements")
            .and_then(Value::as_array)
            .context("KubeTEE release_measurements is not an array")?;
        // An empty release list is the signed withdrawal of every release.
        let mut measurements = std::collections::BTreeSet::new();
        for entry in entries {
            let image_ref = entry
                .get("image_ref")
                .and_then(Value::as_str)
                .context("release measurement has no image_ref")?;
            ensure!(
                !image_ref.is_empty(),
                "release measurement has an empty image_ref"
            );
            ensure!(
                entry
                    .get("measured_at")
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty()),
                "release measurement has no measured_at"
            );
            ensure!(
                entry.get("pods").and_then(Value::as_array).is_some(),
                "release measurement has no pods array"
            );
            let pair = ReferenceMeasurement {
                measurement: decode_hex(entry.get("measurement"), "measurement")?,
                host_data: decode_hex(entry.get("host_data"), "host_data")?,
            };
            ensure!(
                measurements.insert(pair),
                "release_measurements contains a duplicate measurement/host_data pair"
            );
        }
        Ok(Self {
            version,
            not_after,
            canonical,
            original,
            measurements,
            machine_identities,
            policy,
            tcb,
        })
    }

    /// A release pair counts only while some machine may still serve it.
    fn contains(&self, measurement: &[u8; 48], host_data: &[u8; 32]) -> bool {
        let key = ReferenceMeasurement {
            measurement: *measurement,
            host_data: *host_data,
        };
        !self.machine_identities.active.is_empty() && self.measurements.contains(&key)
    }

    pub(crate) fn appraise_snp(&self, candidate: &SnpMeasurements) -> Result<ReferenceMatch> {
        let measurement = self.admits(candidate)?.clone();
        Ok(ReferenceMatch {
            version: self.version,
            document: self.original.clone(),
            canonical_sha256: sha2::Sha256::digest(&self.canonical).into(),
            canonical: self.canonical.clone(),
            measurement,
        })
    }

    /// Every admission condition this document sets for `candidate`: an
    /// active, unrevoked chip, a listed release pair, the exact guest policy
    /// and the TCB floor.
    fn admits(&self, candidate: &SnpMeasurements) -> Result<&ReferenceMeasurement> {
        ensure!(
            !self.machine_identities.revoked.contains(&candidate.chip_id),
            "SNP chip is revoked in KubeTEE's signed machine-identity document"
        );
        ensure!(
            self.machine_identities.active.contains(&candidate.chip_id),
            "SNP chip is not active in KubeTEE's signed machine-identity document"
        );
        let pair = ReferenceMeasurement {
            measurement: candidate.measurement,
            host_data: candidate.host_data,
        };
        let measurement = self.measurements.get(&pair).context(
            "SNP measurement and host_data are not in KubeTEE's signed release allowlist",
        )?;
        let policy = &candidate.report.policy;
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
            raw == self.policy.raw && candidate.policy == raw,
            "SNP raw guest_policy does not exactly match the signed reference"
        );
        let tcb = &candidate.current_tcb;
        for (field, actual, minimum) in [
            ("bootloader", tcb.bootloader, self.tcb.bootloader),
            ("tee", Some(tcb.tee), self.tcb.tee),
            ("snp", Some(tcb.snp), self.tcb.snp),
            ("microcode", tcb.microcode, self.tcb.microcode),
        ] {
            let actual = actual.with_context(|| format!("SNP current_tcb has no {field}"))?;
            ensure!(
                actual >= minimum,
                "SNP current_tcb.{field} {actual} is below signed minimum {minimum}"
            );
        }
        Ok(measurement)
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

fn authenticated_canonical(document: &mut Value, verifying_key: &VerifyingKey) -> Result<Vec<u8>> {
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
    verifying_key
        .verify_strict(&canonical, &signature)
        .map_err(|_| anyhow::anyhow!("KubeTEE measurement document signature does not verify"))?;
    Ok(canonical)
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

/// RFC 8785 JCS for the signed document's JSON input class. Non-integral JSON
/// numbers are rejected rather than serialized with non-JCS floating-point rules.
fn canonicalize(value: &Value) -> Result<Vec<u8>> {
    fn write_json(output: &mut String, value: &Value) -> Result<()> {
        match value {
            Value::Null => output.push_str("null"),
            Value::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
            Value::Number(value) if value.is_u64() || value.is_i64() => {
                write!(output, "{value}")?;
            }
            Value::Number(value) => {
                bail!("non-integral JSON number {value} is outside the document input class")
            }
            Value::String(value) => write_string(output, value),
            Value::Array(values) => {
                output.push('[');
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        output.push(',');
                    }
                    write_json(output, value)?;
                }
                output.push(']');
            }
            Value::Object(values) => {
                output.push('{');
                let mut fields = values.iter().collect::<Vec<_>>();
                fields.sort_unstable_by(|(left, _), (right, _)| {
                    left.encode_utf16().cmp(right.encode_utf16())
                });
                for (index, (name, value)) in fields.into_iter().enumerate() {
                    if index > 0 {
                        output.push(',');
                    }
                    write_string(output, name);
                    output.push(':');
                    write_json(output, value)?;
                }
                output.push('}');
            }
        }
        Ok(())
    }

    fn write_string(output: &mut String, value: &str) {
        output.push('"');
        for character in value.chars() {
            match character {
                '"' => output.push_str("\\\""),
                '\\' => output.push_str("\\\\"),
                '\u{8}' => output.push_str("\\b"),
                '\u{c}' => output.push_str("\\f"),
                '\n' => output.push_str("\\n"),
                '\r' => output.push_str("\\r"),
                '\t' => output.push_str("\\t"),
                character if character <= '\u{1f}' => {
                    let _ = write!(output, "\\u{:04x}", character as u32);
                }
                character => output.push(character),
            }
        }
        output.push('"');
    }

    let mut output = String::new();
    write_json(&mut output, value)?;
    Ok(output.into_bytes())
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
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = reqwest::Client::builder()
            .https_only(true)
            .use_preconfigured_tls(tls)
            .connect_timeout(FETCH_TIMEOUT)
            .timeout(FETCH_TIMEOUT)
            .build()
            .context("build TLS 1.3 KubeTEE measurement document client")?;
        Ok(Self { client, url })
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
            })?
            .error_for_status()
            .context("KubeTEE measurement document endpoint returned an error")?;
        if response
            .content_length()
            .is_some_and(|length| length > MAX_DOCUMENT_BYTES as u64)
        {
            bail!("KubeTEE measurement document exceeds {MAX_DOCUMENT_BYTES} bytes");
        }
        let mut stream = response.bytes_stream();
        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("read KubeTEE measurement document body")?;
            ensure!(
                body.len() + chunk.len() <= MAX_DOCUMENT_BYTES,
                "KubeTEE measurement document exceeds {MAX_DOCUMENT_BYTES} bytes"
            );
            body.extend_from_slice(&chunk);
        }
        Ok(body)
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
    Admitting(Cached),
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

/// The highest signed document version this host has accepted or been told
/// of, kept across restarts when a state directory is configured.
struct HighWater {
    path: Option<PathBuf>,
    mark: std::sync::Mutex<Mark>,
}

#[derive(Clone, Copy)]
enum Mark {
    /// The state file has not been read without error yet.
    Unread,
    Known(Option<u64>),
}

impl HighWater {
    fn new(directory: Option<PathBuf>) -> Self {
        Self {
            mark: std::sync::Mutex::new(if directory.is_some() {
                Mark::Unread
            } else {
                Mark::Known(None)
            }),
            path: directory.map(|directory| directory.join(STATE_FILE)),
        }
    }

    /// The mark, reading the state file on first use. An absent file in an
    /// existing directory is a first run. Anything else that is not a stored
    /// version is an error, and stays one until the state is repaired.
    fn floor(&self) -> Result<Option<u64>> {
        let mut mark = self.mark.lock().unwrap_or_else(PoisonError::into_inner);
        if let Mark::Known(loaded) = *mark {
            return Ok(loaded);
        }
        let path = self
            .path
            .as_deref()
            .context("KubeTEE measurement version state has no path")?;
        let loaded = Self::read(path)?;
        *mark = Mark::Known(loaded);
        Ok(loaded)
    }

    fn read(path: &Path) -> Result<Option<u64>> {
        let directory = path
            .parent()
            .context("KubeTEE measurement version state has no directory")?;
        ensure!(
            std::fs::metadata(directory)
                .with_context(|| format!("read {STATE_DIR_ENV} {}", directory.display()))?
                .is_dir(),
            "{STATE_DIR_ENV} {} is not a directory",
            directory.display()
        );
        let stored = match std::fs::read_to_string(path) {
            Ok(stored) => stored,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("read KubeTEE measurement version state {}", path.display())
                })
            }
        };
        let digits = stored.strip_suffix('\n').unwrap_or(&stored);
        ensure!(
            !digits.is_empty()
                && !digits.starts_with('0')
                && digits.bytes().all(|byte| byte.is_ascii_digit()),
            "KubeTEE measurement version state {} is corrupt",
            path.display()
        );
        digits.parse().map(Some).with_context(|| {
            format!(
                "KubeTEE measurement version state {} is corrupt",
                path.display()
            )
        })
    }

    /// Raise the mark to `version`, on disk first when it is persisted. The
    /// file is written beside its destination, synced, renamed over it, and
    /// the directory synced.
    fn raise(&self, version: u64) -> Result<()> {
        if self.floor()?.is_some_and(|mark| mark >= version) {
            return Ok(());
        }
        if let Some(path) = self.path.as_deref() {
            let write = || -> std::io::Result<()> {
                let temporary = path.with_extension("tmp");
                let mut file = std::fs::File::create(&temporary)?;
                writeln!(file, "{version}")?;
                file.sync_all()?;
                std::fs::rename(&temporary, path)?;
                if let Some(directory) = path.parent() {
                    std::fs::File::open(directory)?.sync_all()?;
                }
                Ok(())
            };
            write().with_context(|| {
                format!(
                    "persist KubeTEE measurement version {version} to {}",
                    path.display()
                )
            })?;
        }
        *self.mark.lock().unwrap_or_else(PoisonError::into_inner) = Mark::Known(Some(version));
        Ok(())
    }
}

/// Operator settings of the document cache.
#[derive(Clone, Debug)]
struct Settings {
    max_staleness: Duration,
    require_not_after: bool,
    state_dir: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_staleness: DEFAULT_MAX_STALENESS,
            require_not_after: false,
            state_dir: None,
        }
    }
}

struct ReferenceInner {
    document: RwLock<Head>,
    refresh: Mutex<()>,
    refresh_generation: AtomicU64,
    fetcher: Arc<dyn DocumentFetch>,
    verifying_key: VerifyingKey,
    max_staleness: Duration,
    require_not_after: bool,
    high_water: HighWater,
    clock: Clock,
}

impl ReferenceInner {
    /// Run `admit` on the cached document, but only while that document is
    /// fresh: inside its own `not_after` and within `max_staleness` of the
    /// last authenticated refresh. Reads the cache only; no network.
    fn with_fresh<T>(&self, admit: impl FnOnce(&AuthenticatedDocument) -> Result<T>) -> Result<T> {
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
        ensure_unexpired(cached.document.not_after, (self.clock)())?;
        admit(&cached.document)
    }

    fn validate(&self, signed: SignedDocument) -> Result<AuthenticatedDocument, Rejected> {
        let document = AuthenticatedDocument::validate(signed, (self.clock)())?;
        if self.require_not_after && document.not_after.is_none() {
            return Err(Rejected::ignored(anyhow::anyhow!(
                "KubeTEE measurement document has no not_after and {REQUIRE_NOT_AFTER_ENV} is set"
            )));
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

/// The standing admission of one attested SNP connection: it holds only
/// while the cached document is fresh and still admits the connection's
/// chip, release, guest policy and TCB.
pub(crate) struct SnpApproval {
    cache: ReferenceCache,
    candidate: Box<SnpMeasurements>,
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
        self.cache
            .inner
            .with_fresh(|document| document.admits(&self.candidate).map(|_| ()))
            .is_ok()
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
        let settings = Settings {
            max_staleness: max_staleness_from(env_value(MAX_STALENESS_ENV)?.as_deref())?,
            require_not_after: require_not_after_from(
                env_value(REQUIRE_NOT_AFTER_ENV)?.as_deref(),
            )?,
            state_dir: state_dir_from(env_value(STATE_DIR_ENV)?.as_deref())?,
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
                refresh: Mutex::new(()),
                refresh_generation: AtomicU64::new(0),
                fetcher,
                verifying_key,
                max_staleness: settings.max_staleness,
                require_not_after: settings.require_not_after,
                high_water: HighWater::new(settings.state_dir),
                clock,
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
        let _refresh = self.inner.refresh.lock().await;
        self.refresh_locked().await
    }

    async fn refresh_locked(&self) -> Result<()> {
        let result = async {
            // Staleness counts from before the fetch: the document is at
            // least as old as the request that returned it.
            let refreshed_at = Instant::now();
            let bytes = self.inner.fetcher.fetch().await?;
            self.adopt(&bytes, refreshed_at)
        }
        .await;
        self.inner
            .refresh_generation
            .fetch_add(1, AtomicOrdering::Release);
        result
    }

    /// Decide what fetched `bytes` do to the cache. Bytes whose signature
    /// does not verify change nothing. A signed document below the version
    /// high-water mark, or not above a different cached one, is refused. A
    /// signed document that fails validation changes the cache only as its
    /// [`Effect`] says, and only when it is newer than the cache.
    fn adopt(&self, bytes: &[u8], refreshed_at: Instant) -> Result<()> {
        let inner = &self.inner;
        let signed = SignedDocument::authenticate(bytes, &inner.verifying_key)?;
        let floor = inner.high_water.floor()?;
        let signed_version = signed.version;
        let canonical = signed.canonical.clone();
        let candidate = match inner.validate(signed) {
            Ok(candidate) => candidate,
            Err(Rejected { effect, error }) => {
                let (Some(version), Effect::Superseded | Effect::Withdrawn) =
                    (signed_version, effect)
                else {
                    return Err(error);
                };
                let mut head = inner
                    .document
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                if head
                    .version()
                    .max(floor)
                    .is_none_or(|known| version > known)
                {
                    *head = Head::Refused {
                        version,
                        reason: format!("{error:#}"),
                    };
                    drop(head);
                    if effect == Effect::Withdrawn {
                        inner.high_water.raise(version)?;
                    }
                }
                return Err(error);
            }
        };
        {
            let mut head = inner
                .document
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            match &mut *head {
                Head::Admitting(current) if current.document.canonical == canonical => {
                    current.refreshed_at = refreshed_at;
                    return Ok(());
                }
                Head::Admitting(current) => ensure!(
                    candidate.version > current.document.version,
                    "KubeTEE measurement document version {} does not advance cached version {}",
                    candidate.version,
                    current.document.version
                ),
                Head::Refused { version, .. } => ensure!(
                    candidate.version >= *version,
                    "KubeTEE measurement document version {} is below refused signed version {version}",
                    candidate.version
                ),
                Head::Empty => {}
            }
        }
        ensure!(
            floor.is_none_or(|mark| candidate.version >= mark),
            "KubeTEE measurement document version {} is below the highest version {} this host has accepted",
            candidate.version,
            floor.unwrap_or_default()
        );
        // Only this refresh, under the refresh lock, writes the cache, so
        // the mark is on disk before the document it covers admits anything.
        if let Err(error) = inner.high_water.raise(candidate.version) {
            *inner
                .document
                .write()
                .unwrap_or_else(PoisonError::into_inner) = Head::Refused {
                version: candidate.version,
                reason: format!("{error:#}"),
            };
            return Err(error);
        }
        *inner
            .document
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Head::Admitting(Cached {
            document: candidate,
            refreshed_at,
        });
        Ok(())
    }

    fn contains(&self, measurement: &[u8; 48], host_data: &[u8; 32]) -> bool {
        self.inner
            .with_fresh(|document| Ok(document.contains(measurement, host_data)))
            .unwrap_or(false)
    }

    /// Admit only an exact pair present in the fresh authenticated cache. A
    /// miss, a stale cache and an expired document each perform an immediate
    /// refresh before deciding.
    ///
    /// # Errors
    /// Returns an error when no authenticated document can be loaded, when the
    /// synchronized refresh fails, or when the exact pair is absent afterward.
    pub async fn ensure_member(&self, measurement: &[u8; 48], host_data: &[u8; 32]) -> Result<()> {
        if self.contains(measurement, host_data) {
            return Ok(());
        }
        let generation = self.inner.refresh_generation.load(AtomicOrdering::Acquire);
        let _refresh = self.inner.refresh.lock().await;
        if self.contains(measurement, host_data) {
            return Ok(());
        }
        if self.inner.refresh_generation.load(AtomicOrdering::Acquire) == generation {
            self.refresh_locked().await?;
        }
        ensure!(
            self.contains(measurement, host_data),
            "SNP measurement and host_data are not in KubeTEE's signed release allowlist"
        );
        Ok(())
    }

    fn appraise_current(&self, candidate: &SnpMeasurements) -> Result<ReferenceMatch> {
        self.inner
            .with_fresh(|document| document.appraise_snp(candidate))
    }

    /// Require release, active-chip and policy/TCB admission in one fresh
    /// document. A miss, a stale cache and an expired document share one
    /// immediate refresh; a cached hit reads the cache only.
    ///
    /// # Errors
    /// Returns the appraisal failure after retrying one synchronized refresh.
    /// Any missing, stale or expired document, machine identity, release
    /// pair, policy/TCB requirement, or failed refresh is rejected.
    pub async fn appraise_snp(&self, candidate: &SnpMeasurements) -> Result<ReferenceMatch> {
        if let Ok(matched) = self.appraise_current(candidate) {
            return Ok(matched);
        }
        let generation = self.inner.refresh_generation.load(AtomicOrdering::Acquire);
        let _refresh = self.inner.refresh.lock().await;
        if let Ok(matched) = self.appraise_current(candidate) {
            return Ok(matched);
        }
        if self.inner.refresh_generation.load(AtomicOrdering::Acquire) == generation {
            self.refresh_locked().await?;
        }
        self.appraise_current(candidate)
    }

    /// The standing approval a pooled connection admitted for `candidate`
    /// carries, so each later use re-reads the cache.
    pub(crate) fn approval(&self, candidate: &SnpMeasurements) -> Arc<dyn Approval> {
        Arc::new(SnpApproval {
            cache: self.clone(),
            candidate: Box::new(candidate.clone()),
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
    pub(crate) fn from_signed_snapshot_for_test(
        bytes: &[u8],
        verifying_key: &VerifyingKey,
        clock: Clock,
    ) -> Result<Self> {
        let document = AuthenticatedDocument::parse_at(bytes, verifying_key, clock())?;
        let cache = Self::with_parts(
            Arc::new(OfflineDocumentFetch),
            *verifying_key,
            DEFAULT_MAX_STALENESS,
            clock,
        );
        cache.replace_for_test(document);
        Ok(cache)
    }

    fn replace_for_test(&self, document: AuthenticatedDocument) {
        *self
            .inner
            .document
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Head::Admitting(Cached {
            document,
            refreshed_at: Instant::now(),
        });
    }

    /// Replace the cached document with a newer signed one, as a refresh does.
    pub(crate) fn publish_for_test(&self, bytes: &[u8]) -> Result<()> {
        let document = AuthenticatedDocument::parse_at(
            bytes,
            &self.inner.verifying_key,
            (self.inner.clock)(),
        )?;
        self.replace_for_test(document);
        Ok(())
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

    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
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
        let signature = signing_key().sign(&canonicalize(&document).unwrap());
        document["signature"] = serde_json::json!({
            "alg": "ed25519",
            "key_id": "synthetic-reference-test-key",
            "canonicalization": "RFC8785-without-signature-member",
            "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        });
        serde_json::to_vec(&document).unwrap()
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
                Ok(signed_document(cache_document(2, listed()))),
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
                format!("{error:#}").contains("below refused signed version 2"),
                "{error:#}"
            );
            assert!(!cache.contains(&measurement, &host_data), "{expected}");

            cache.refresh().await.unwrap();
            assert!(cache.contains(&measurement, &host_data), "{expected}");
        }
    }

    #[tokio::test]
    async fn an_invalid_signed_document_that_is_not_newer_changes_nothing() {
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
            assert!(
                cache.contains(&measurement, &host_data),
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
            std::fs::read_to_string(self.file()).unwrap()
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

    #[tokio::test]
    async fn a_first_run_adopts_the_first_verified_version_and_persists_it() {
        let state = StateDir::new();
        let cache = started(&state.0, vec![Ok(state_document(7)), Ok(state_document(9))]);
        assert!(!state.file().exists());
        cache.refresh().await.unwrap();
        assert!(admits(&cache));
        assert_eq!(state.mark(), "7\n");
        cache.refresh().await.unwrap();
        assert_eq!(state.mark(), "9\n");
        assert!(!state.file().with_extension("tmp").exists());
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
    async fn a_newer_expired_document_stops_admissions_without_raising_the_mark() {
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
                Ok(state_document(2)),
            ],
        );
        cache.refresh().await.unwrap();

        let error = cache.refresh().await.unwrap_err();
        assert!(format!("{error:#}").contains("is expired"), "{error:#}");
        assert!(!admits(&cache));
        assert_eq!(state.mark(), "1\n");

        cache.refresh().await.unwrap_err();
        assert!(!admits(&cache));
        cache.refresh().await.unwrap();
        assert!(admits(&cache));
        assert_eq!(state.mark(), "2\n");

        let restarted = started(&state.0, vec![Ok(expired)]);
        restarted.refresh().await.unwrap_err();
        assert_eq!(state.mark(), "2\n");
    }

    #[tokio::test]
    async fn an_expired_document_on_a_first_run_leaves_no_state() {
        let state = StateDir::new();
        let mut expired = cache_document(5, vec![]);
        expired["not_after"] = "2026-12-02T00:00:00Z".into();
        let cache = started(
            &state.0,
            vec![Ok(signed_document(expired)), Ok(state_document(4))],
        );
        cache.refresh().await.unwrap_err();
        assert!(!state.file().exists());
        cache.refresh().await.unwrap_err();
        assert!(!admits(&cache));
        assert!(!state.file().exists());

        let restarted = started(&state.0, vec![Ok(state_document(4))]);
        restarted.refresh().await.unwrap();
        assert!(admits(&restarted));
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
            candidate: Box::new(candidate.clone()),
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
        let report = genuine_report();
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
            cache.appraise_snp(&report).await.unwrap();
            let approval = standing(&cache, &report);
            assert!(approval.holds(), "{name}: admitted before the update");
            cache.refresh().await.unwrap();
            assert!(!approval.holds(), "{name}: still approved after the update");
            assert_eq!(fetcher.calls(), 2, "{name}: holds() fetched");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_standing_approval_ends_when_the_document_goes_stale_or_expires() {
        let report = genuine_report();
        let (cache, _) = genuine_cache(vec![Ok(republished(17, |document| {
            document.as_object_mut().unwrap().remove("not_after");
        }))]);
        cache.appraise_snp(&report).await.unwrap();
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
        cache.appraise_snp(&report).await.unwrap();
        let approval = standing(&cache, &report);
        offset.store(299, Ordering::SeqCst);
        assert!(approval.holds());
        offset.store(300, Ordering::SeqCst);
        assert!(!approval.holds());
    }

    #[tokio::test]
    async fn equal_or_lower_versions_cannot_replace_the_allowlist() {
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
        let fetcher = QueueFetch::new(vec![Ok(first), Ok(equal), Ok(older)]);
        let cache = ReferenceCache::with_fetcher(fetcher, signing_key().verifying_key());

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        for expected_version in [4, 3] {
            let error = cache.refresh().await.unwrap_err();
            assert!(
                format!("{error:#}").contains(&format!(
                    "version {expected_version} does not advance cached version 4"
                )),
                "{error:#}"
            );
            cache.ensure_member(&measurement, &host_data).await.unwrap();
        }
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
    const SYNTHETIC_CHIP: &str =
        "6675475b98dd9dd7d495c3177cbd867aec663ff1f1a0df9333349d54bbcc166f9bd3fd64d195e8ef553f587f6339ce0de26117386b7f23b819fb8de832e37f3f";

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

    fn parse_strict(document: Value) -> Result<AuthenticatedDocument> {
        AuthenticatedDocument::parse_at(
            &signed_document(document),
            &signing_key().verifying_key(),
            "2026-12-02T00:00:00Z".parse().unwrap(),
        )
    }

    #[test]
    fn the_genuine_public_v17_document_passes_strict_authentication_and_policy_parsing() {
        let document = AuthenticatedDocument::parse_at(
            PUBLIC_V17,
            &pinned_verifying_key().unwrap(),
            "2026-12-02T00:00:00Z".parse().unwrap(),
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
        let root: Value = serde_json::from_str(LIVE_SNP).unwrap();
        let evidence =
            crate::kubetee_verify::evidence_snp::parse_snp(&root["evidence"]["snp"]).unwrap();
        crate::kubetee_verify::evidence_snp::verify_snp(
            &evidence,
            root["evidence"]["quote_report_data"].as_str(),
            "2026-12-02T00:00:00Z".parse().unwrap(),
        )
        .unwrap()
    }

    fn public_value() -> Value {
        let mut value: Value = serde_json::from_slice(PUBLIC_V17).unwrap();
        value.as_object_mut().unwrap().remove("signature");
        value
    }

    fn public_document() -> AuthenticatedDocument {
        AuthenticatedDocument::parse_at(
            PUBLIC_V17,
            &pinned_verifying_key().unwrap(),
            "2026-12-02T00:00:00Z".parse().unwrap(),
        )
        .unwrap()
    }

    fn synthetic_public_document(value: Value) -> AuthenticatedDocument {
        AuthenticatedDocument::parse_at(
            &signed_document(value),
            &signing_key().verifying_key(),
            "2026-12-02T00:00:00Z".parse().unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn genuine_report_and_every_signed_release_pair_appraise_in_the_same_document() {
        let document = public_document();
        let released: Vec<_> = document.measurements.iter().cloned().collect();
        assert_eq!(released.len(), 3);
        for pair in released {
            let mut report = genuine_report();
            // Selection-only candidates for the other signed rollout entries;
            // no claim is made that the genuine raw report is being re-signed.
            report.measurement = pair.measurement;
            report.host_data = pair.host_data;
            report.report.measurement = pair.measurement;
            report.report.host_data = pair.host_data;
            let matched = document.appraise_snp(&report).unwrap();
            assert_eq!(matched.version, 17);
            assert_eq!(matched.document, PUBLIC_V17);
            assert_eq!(matched.measurement, pair);
        }
    }

    #[test]
    fn machine_revocation_precedes_active_membership_and_a_release_pair_cannot_revive_it() {
        let other = "00".repeat(64);
        let live_chip = hex::encode(genuine_report().chip_id);
        let mut revoked = public_value();
        revoked["attestation"]["machine_identity"]["active"] = serde_json::json!([
            {"type": "amd-sev-snp-chip-id", "chip_id": other}
        ]);
        revoked["attestation"]["machine_identity"]["revoked"] = serde_json::json!([
            {"type": "amd-sev-snp-chip-id", "chip_id": live_chip}
        ]);
        let error = synthetic_public_document(revoked)
            .appraise_snp(&genuine_report())
            .unwrap_err();
        assert!(error.to_string().contains("revoked"), "{error:#}");

        let mut nonmember = public_value();
        nonmember["attestation"]["machine_identity"]["active"] = serde_json::json!([
            {"type": "amd-sev-snp-chip-id", "chip_id": "11".repeat(64)}
        ]);
        let error = synthetic_public_document(nonmember)
            .appraise_snp(&genuine_report())
            .unwrap_err();
        assert!(error.to_string().contains("active"), "{error:#}");

        let mut no_pair = public_value();
        no_pair["release_measurements"][0]["measurement"] = "22".repeat(48).into();
        no_pair["release_measurements"]
            .as_array_mut()
            .unwrap()
            .truncate(1);
        let error = synthetic_public_document(no_pair)
            .appraise_snp(&genuine_report())
            .unwrap_err();
        assert!(error.to_string().contains("release"), "{error:#}");
    }

    #[test]
    fn every_policy_component_and_the_exact_raw_guest_policy_are_compared() {
        let document = public_document();
        let mutations: Vec<fn(&mut sev::firmware::guest::AttestationReport)> = vec![
            |report| report.policy.set_debug_allowed(true),
            |report| report.policy.set_migrate_ma_allowed(true),
            |report| report.policy.set_smt_allowed(false),
            |report| report.policy.set_abi_major(1),
            |report| report.policy.set_abi_minor(1),
        ];
        for (index, mutate) in mutations.into_iter().enumerate() {
            let mut report = genuine_report();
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
            .appraise_snp(&genuine_report())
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
                public_document()
            };
            let floor = baseline.max(1);
            for (value, accepted) in [(floor, true), (floor - 1, false), (floor + 1, true)] {
                let mut report = genuine_report();
                set(&mut report.report.current_tcb, value);
                report.current_tcb = report.report.current_tcb;
                let result = document.appraise_snp(&report);
                assert_eq!(result.is_ok(), accepted, "{field}={value}: {result:?}");
            }
        }
        for field in ["bootloader", "microcode"] {
            let mut report = genuine_report();
            if field == "bootloader" {
                report.report.current_tcb.bootloader = None;
            } else {
                report.report.current_tcb.microcode = None;
            }
            report.current_tcb = report.report.current_tcb;
            assert!(
                public_document().appraise_snp(&report).is_err(),
                "missing {field} passed"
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
