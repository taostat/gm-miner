//! AMD SEV-SNP evidence checks for the `kubetee.attestation.v2` gateway.
//!
//! The `kubetee` gateway runs on AMD SEV-SNP (`kata-qemu-snp-runtime-rs`), so
//! its `/v1/attestation` response carries SNP evidence in `evidence.snp`
//! (`raw_report`, `cert_chain`) rather than an Intel TDX `quote`. This module
//! appraises that evidence:
//!
//!   1. **Parse** `evidence.snp.raw_report` (the exact 1184-byte AMD-signed
//!      report) with `sev`'s `AttestationReport::from_bytes`.
//!   2. **AMD chain + root pin** — ARK→ASK→VCEK built from `cert_chain`, each
//!      chain leg verified *and the ARK pinned to AMD's root for the report's
//!      processor generation* (Milan/Genoa/Turin from
//!      `sev::certs::snp::builtin`). Without the pin a forged self-signed
//!      chain would verify; the pin is what makes the chain genuinely
//!      traceable to AMD. Every certificate must be inside its validity
//!      period.
//!   3. **Report signature** — the report's ECDSA P-384/SHA-384 signature over
//!      the first `0x2a0` bytes of `raw_report` exactly as served, checked
//!      against the root-anchored VCEK. `sev`'s own report check signs a
//!      re-encoding of the parsed report, which writes zeroes for the reserved
//!      bytes inside each TCB version, so it is not used.
//!   4. **Policy + identity** — after authentication, debugging and
//!      migration-agent association must be disallowed, VMPL must be 0, and the
//!      report version must be 3..=5. The VCEK must be the key AMD issued for
//!      the report's chip at the firmware level it claims, and that level
//!      must be at or above the AMD-SB-3059 one with its mitigation verified
//!      (the `snp_platform` module). The measured registers
//!      (`measurement`, `host_data`) are read from the signed report for the
//!      caller to match against its expected reference.
//!
//! Every check fails closed: a mismatch, a malformed field, or an absent
//! expected value is an error, never a pass. Field offsets follow the AMD
//! SEV-SNP ABI report layout and are cross-checked against
//! `evidence.quote_report_data` (which must equal the report's `report_data`).

use std::sync::Arc;

use anyhow::{ensure, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ring::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_FIXED};
use sev::certs::snp::{Certificate, Chain, Verifiable};
use sev::firmware::guest::{AttestationReport, PlatformInfo};
use sev::firmware::host::TcbVersion;
use sev::parser::ByteParser;
use sha2::Digest as _;

use crate::kubetee_verify::snp_platform::{self, Generation};

/// AMD SEV-SNP ABI report layout offsets (the fields this verifier reads).
///
/// The report is a 1184-byte little-endian structure. These offsets are the
/// canonical AMD ABI (`ATTESTATION_REPORT`); `report_data` is 64 bytes at
/// `0x0050`, the launch digest `measurement` 48 bytes at `0x0090`, and
/// `host_data` (the Kata init-data digest) 32 bytes at `0x00C0`.
const REPORT_LEN: usize = 1184;
/// The signed body: everything before the signature field.
const SIGNED_LEN: usize = 0x2a0;
/// `SIGNATURE_ALGO` (`0x34`): 1 is ECDSA P-384 with SHA-384.
const SIGNATURE_ALGO: std::ops::Range<usize> = 0x0034..0x0038;
/// The signature's `R` then `S`, each 72 bytes little-endian, zero-extended.
const SIGNATURE_COMPONENT_LEN: usize = 72;
const P384_SCALAR_LEN: usize = 48;
/// `id-ecPublicKey` and the `secp384r1` curve it must name in a VCEK.
const EC_PUBLIC_KEY_OID: &str = "1.2.840.10045.2.1";
const SECP384R1_OID: &str = "1.3.132.0.34";
#[cfg(test)]
const POLICY: std::ops::Range<usize> = 0x0008..0x0010;
#[cfg(test)]
const MEASUREMENT: std::ops::Range<usize> = 0x0090..0x00C0;

/// The exact ARK/ASK collateral authenticated before the report signature.
/// This deliberately retains the ARK→ASK intermediate, not an ASK→VCEK CRL
/// decision, for the subsequent parent-ARK intermediate-CRL appraisal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedIntermediate {
    pub(crate) generation: Generation,
    pub(crate) not_after: DateTime<Utc>,
    pub ark_der: Vec<u8>,
    pub ask_der: Vec<u8>,
    pub vcek_der: Vec<u8>,
}

/// The measured registers and typed hardware state of an authenticated SNP
/// report. No field below is recovered from an unsigned report JSON mirror.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnpMeasurements {
    /// The 64-byte `report_data` the AMD report committed (the v2 binding).
    pub report_data: [u8; 64],
    /// The guest launch digest (`MEASUREMENT`, 48 bytes).
    pub measurement: [u8; 48],
    /// The Kata init-data digest (`HOST_DATA`, 32 bytes).
    pub host_data: [u8; 32],
    /// The raw `SNP_GUEST_POLICY` (debug + ABI flags).
    pub policy: u64,
    /// The parsed report whose chain and signature were verified first.
    pub report: AttestationReport,
    pub chip_id: [u8; 64],
    /// Current TCB, distinct from `reported_tcb` used for VCEK derivation.
    pub current_tcb: TcbVersion,
    pub platform_info: PlatformInfo,
    pub(crate) intermediate: VerifiedIntermediate,
    /// Exact raw evidence retained for non-secret offline replay receipts.
    pub evidence: SnpEvidence,
}

/// One `evidence.snp.cert_chain[]` entry (`{cert_type, data:[bytes]}`, raw DER).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertEntry {
    pub cert_type: String,
    pub der: Vec<u8>,
}

/// The SNP evidence node of a `kubetee.attestation.v2` response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnpEvidence {
    /// The exact 1184-byte AMD-signed report (`evidence.snp.raw_report`).
    pub raw_report: Vec<u8>,
    /// The `cert_chain` VCEK/ASK/ARK entries (raw DER).
    pub cert_chain: Vec<CertEntry>,
    report_mirror: Arc<serde_json::Map<String, serde_json::Value>>,
}

fn decode_b64(value: &str) -> Result<Vec<u8>> {
    // Live captures wrap long values with interior whitespace; strip it, then
    // accept padded/unpadded base64url or standard base64.
    let cleaned: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    URL_SAFE_NO_PAD
        .decode(cleaned.trim_end_matches('='))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| STANDARD.decode(&cleaned))
        .context("bad base64")
}

fn cert_entry(node: &serde_json::Value) -> Result<CertEntry> {
    let cert_type = node
        .get("cert_type")
        .and_then(|v| v.as_str())
        .context("snp cert_chain entry has no cert_type")?
        .to_string();
    let data = node
        .get("data")
        .and_then(|v| v.as_array())
        .context("snp cert_chain entry has no data bytes")?;
    let mut der = Vec::with_capacity(data.len());
    for (i, b) in data.iter().enumerate() {
        der.push(
            b.as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .with_context(|| format!("snp cert_chain data[{i}] is not a byte"))?,
        );
    }
    ensure!(!der.is_empty(), "snp cert_chain entry {cert_type} is empty");
    Ok(CertEntry { cert_type, der })
}

/// Parse the `evidence.snp` node of a response into [`SnpEvidence`], failing
/// closed on a missing or malformed `raw_report` / `cert_chain`.
///
/// # Errors
///
/// Returns an error for an unsupported schema, a missing or empty report
/// mirror, a `raw_report` that does not decode from base64 to exactly 1184
/// bytes, or a missing or malformed `cert_chain`.
pub fn parse_snp(node: &serde_json::Value) -> Result<SnpEvidence> {
    let object = node.as_object().context("evidence.snp is not an object")?;
    ensure!(
        object.get("schema").and_then(serde_json::Value::as_str) == Some("kubetee.snp-evidence/1"),
        "evidence.snp has an unsupported schema"
    );
    let report_mirror = object
        .get("attestation_report")
        .and_then(serde_json::Value::as_object)
        .filter(|report| !report.is_empty())
        .context("evidence.snp.attestation_report mirror is absent or empty")?;
    let raw_report = node
        .get("raw_report")
        .and_then(|v| v.as_str())
        .context("evidence.snp.raw_report missing")?;
    let raw_report = decode_b64(raw_report).context("decode evidence.snp.raw_report")?;
    ensure!(
        raw_report.len() == REPORT_LEN,
        "evidence.snp.raw_report is {} bytes, expected {REPORT_LEN}",
        raw_report.len()
    );
    ensure!(
        object
            .get("raw_report_len")
            .and_then(serde_json::Value::as_u64)
            == Some(REPORT_LEN as u64),
        "evidence.snp.raw_report_len does not match the AMD report size"
    );
    let raw_sha256 = object
        .get("raw_report_sha256")
        .and_then(serde_json::Value::as_str)
        .context("evidence.snp.raw_report_sha256 missing")?;
    ensure!(
        raw_sha256.len() == 64
            && raw_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && raw_sha256 == hex::encode(sha2::Sha256::digest(&raw_report)),
        "evidence.snp.raw_report_sha256 does not match raw_report"
    );
    let chain_node = node
        .get("cert_chain")
        .and_then(|v| v.as_array())
        .context("evidence.snp.cert_chain missing")?;
    let cert_chain = chain_node
        .iter()
        .map(cert_entry)
        .collect::<Result<Vec<_>>>()
        .context("parse evidence.snp.cert_chain")?;
    Ok(SnpEvidence {
        raw_report,
        cert_chain,
        report_mirror: Arc::new(report_mirror.clone()),
    })
}

/// Build the ARK→ASK→VCEK chain from `cert_chain` (VCEK/ASK/ARK raw-DER
/// entries), **pin the ARK to AMD's root for `generation`** and check every
/// certificate's validity period before verifying the chain signatures.
/// Returns the chain and the VCEK's DER. Fails closed if any leg is absent,
/// outside its validity at `now`, or the root is not AMD's for the report's
/// generation.
fn verify_anchored_chain(
    cert_chain: &[CertEntry],
    generation: Generation,
    now: DateTime<Utc>,
) -> Result<VerifiedIntermediate> {
    let find = |kind: &str| -> Result<(Certificate, &[u8])> {
        let mut matches = cert_chain
            .iter()
            .filter(|e| e.cert_type.trim().eq_ignore_ascii_case(kind));
        let entry = matches
            .next()
            .with_context(|| format!("snp cert_chain has no {kind}"))?;
        ensure!(
            matches.next().is_none(),
            "snp cert_chain has more than one {kind}"
        );
        let certificate =
            Certificate::from_der(&entry.der).map_err(|e| anyhow::anyhow!("parse {kind}: {e}"))?;
        Ok((certificate, entry.der.as_slice()))
    };
    let ((ark, ark_der), (ask, ask_der), (vcek, vcek_der)) =
        (find("ARK")?, find("ASK")?, find("VCEK")?);

    // Root pin: the served ARK must be AMD's root for the generation the
    // report is from. `Chain::verify` alone only proves self-consistency — a
    // forged self-signed ARK would pass it. This pin is the actual root of
    // trust.
    let served_ark_der = ark
        .to_der()
        .map_err(|e| anyhow::anyhow!("served ARK DER: {e}"))?;
    let anchored = Certificate::from_pem(generation.ark_pem())
        .and_then(|root| root.to_der())
        .is_ok_and(|root_der| root_der == served_ark_der);
    ensure!(anchored, "SNP ARK is not AMD's {generation} root");

    let not_after = snp_platform::ensure_valid_at("ARK", ark_der, now)?
        .min(snp_platform::ensure_valid_at("ASK", ask_der, now)?)
        .min(snp_platform::ensure_valid_at("VCEK", vcek_der, now)?);

    Chain::from((&ask, &ark, &vcek))
        .verify()
        .map_err(|_| anyhow::anyhow!("SNP certificate chain does NOT verify (ARK->ASK->VCEK)"))?;
    Ok(VerifiedIntermediate {
        generation,
        not_after,
        ark_der: ark_der.to_vec(),
        ask_der: ask_der.to_vec(),
        vcek_der: vcek_der.to_vec(),
    })
}

/// Verify the report's ECDSA P-384/SHA-384 signature over the signed body of
/// `raw_report` exactly as served, under the chain-verified VCEK.
fn verify_report_signature(raw_report: &[u8], vcek_der: &[u8]) -> Result<()> {
    let refused = || anyhow::anyhow!("SNP report signature does NOT verify against the VCEK");
    ensure!(
        raw_report.len() == REPORT_LEN,
        "SNP raw_report is {} bytes, expected {REPORT_LEN}",
        raw_report.len()
    );
    ensure!(
        raw_report[SIGNATURE_ALGO] == 1_u32.to_le_bytes(),
        "SNP report signature algorithm is not ECDSA P-384 with SHA-384"
    );
    let (_, vcek) = x509_parser::parse_x509_certificate(vcek_der)
        .map_err(|error| anyhow::anyhow!("parse SNP VCEK certificate: {error}"))?;
    let key = vcek.public_key();
    let curve = key
        .algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok());
    ensure!(
        key.algorithm.algorithm.to_id_string() == EC_PUBLIC_KEY_OID
            && curve.is_some_and(|curve| curve.to_id_string() == SECP384R1_OID),
        "SNP VCEK key is not an ECDSA P-384 key"
    );
    // ring takes big-endian r||s; the report stores each little-endian in a
    // 72-byte field whose upper 24 bytes are zero for P-384.
    let mut signature = [0_u8; 2 * P384_SCALAR_LEN];
    let (components, _) = raw_report[SIGNED_LEN..SIGNED_LEN + 2 * SIGNATURE_COMPONENT_LEN]
        .as_chunks::<SIGNATURE_COMPONENT_LEN>();
    let (scalars, _) = signature.as_chunks_mut::<P384_SCALAR_LEN>();
    for (component, fixed) in components.iter().zip(scalars) {
        let (scalar, padding) = component.split_at(P384_SCALAR_LEN);
        if padding.iter().any(|byte| *byte != 0) {
            return Err(refused());
        }
        fixed.copy_from_slice(scalar);
        fixed.reverse();
    }
    UnparsedPublicKey::new(
        &ECDSA_P384_SHA384_FIXED,
        key.subject_public_key.data.as_ref(),
    )
    .verify(&raw_report[..SIGNED_LEN], &signature)
    .map_err(|_| refused())
}

/// Everything checked on a report once it is authenticated: the guest policy,
/// that the VCEK it verified under is AMD's key for the chip and firmware
/// level it claims, and that this level is at or above the AMD-SB-3059 one.
fn enforce_post_auth(
    report: &AttestationReport,
    vcek_der: &[u8],
    generation: Generation,
) -> Result<()> {
    enforce_post_auth_policy(report)?;
    snp_platform::ensure_vcek_issued_for(vcek_der, report, generation)?;
    snp_platform::ensure_firmware_floor(report, generation)?;
    snp_platform::ensure_alias_check_complete(report)
}

/// Enforce SNP report policy only after chain and report-signature authentication.
/// Direct synthetic mutations of a parsed report can exercise this private seam
/// in unit tests without being represented as genuinely signed negative reports.
fn enforce_post_auth_policy(report: &AttestationReport) -> Result<()> {
    ensure!(
        !report.policy.debug_allowed(),
        "SNP guest policy has DEBUG_ALLOWED set"
    );
    ensure!(
        !report.policy.migrate_ma_allowed(),
        "SNP guest policy has MIGRATE_MA_ALLOWED set"
    );
    ensure!(
        report.vmpl == 0,
        "SNP report VMPL is {}, expected 0",
        report.vmpl
    );
    ensure!(
        (3..=5).contains(&report.version),
        "SNP report version is {}, expected 3..=5",
        report.version
    );
    Ok(())
}

fn mirror_bytes<const N: usize>(value: &serde_json::Value, name: &str) -> Result<[u8; N]> {
    let values = value
        .as_array()
        .with_context(|| format!("SNP report mirror {name} is not an array"))?;
    ensure!(
        values.len() == N,
        "SNP report mirror {name} is not {N} bytes"
    );
    let mut decoded = [0_u8; N];
    for (index, (destination, value)) in decoded.iter_mut().zip(values).enumerate() {
        *destination = value
            .as_u64()
            .and_then(|number| u8::try_from(number).ok())
            .with_context(|| format!("SNP report mirror {name}[{index}] is not a byte"))?;
    }
    Ok(decoded)
}

fn mirror_tcb(node: &serde_json::Value, name: &str, tcb: TcbVersion) -> Result<()> {
    let object = node
        .as_object()
        .with_context(|| format!("SNP report mirror {name} is not an object"))?;
    for (field, actual) in [
        ("bootloader", tcb.bootloader),
        ("tee", Some(tcb.tee)),
        ("snp", Some(tcb.snp)),
        ("microcode", tcb.microcode),
        ("fmc", tcb.fmc),
    ] {
        let mirror = object
            .get(field)
            .with_context(|| format!("SNP report mirror {name} lacks {field}"))?;
        match actual {
            Some(actual) => ensure!(
                mirror.as_u64() == Some(u64::from(actual)),
                "SNP report mirror {name}.{field} disagrees with the authenticated report"
            ),
            None => ensure!(
                mirror.is_null(),
                "SNP report mirror {name}.{field} has an unexpected value"
            ),
        }
    }
    Ok(())
}

/// Parse the served mirror strictly, but only compare it after authenticating
/// the raw AMD report. Mirror values never become appraisal inputs.
fn check_report_mirror(
    mirror: &serde_json::Map<String, serde_json::Value>,
    report: &AttestationReport,
) -> Result<()> {
    for (field, actual) in [
        ("version", u64::from(report.version)),
        ("vmpl", u64::from(report.vmpl)),
        (
            "policy",
            u64::from_le_bytes(report.policy.to_bytes().map_err(|error| {
                anyhow::anyhow!("encode authenticated SNP guest policy: {error}")
            })?),
        ),
    ] {
        ensure!(
            mirror.get(field).and_then(serde_json::Value::as_u64) == Some(actual),
            "SNP report mirror {field} disagrees with the authenticated report"
        );
    }
    ensure!(
        mirror_bytes::<64>(
            mirror
                .get("report_data")
                .context("SNP mirror lacks report_data")?,
            "report_data"
        )? == report.report_data,
        "SNP report mirror report_data disagrees with the authenticated report"
    );
    ensure!(
        mirror_bytes::<48>(
            mirror
                .get("measurement")
                .context("SNP mirror lacks measurement")?,
            "measurement"
        )? == report.measurement,
        "SNP report mirror measurement disagrees with the authenticated report"
    );
    ensure!(
        mirror_bytes::<32>(
            mirror
                .get("host_data")
                .context("SNP mirror lacks host_data")?,
            "host_data"
        )? == report.host_data,
        "SNP report mirror host_data disagrees with the authenticated report"
    );
    ensure!(
        mirror_bytes::<64>(
            mirror.get("chip_id").context("SNP mirror lacks chip_id")?,
            "chip_id"
        )? == report.chip_id,
        "SNP report mirror chip_id disagrees with the authenticated report"
    );
    ensure!(
        mirror.get("plat_info").and_then(serde_json::Value::as_u64)
            == Some(u64::from(report.plat_info)),
        "SNP report mirror plat_info disagrees with the authenticated report"
    );
    for (field, tcb) in [
        ("current_tcb", &report.current_tcb),
        ("reported_tcb", &report.reported_tcb),
        ("launch_tcb", &report.launch_tcb),
        ("committed_tcb", &report.committed_tcb),
    ] {
        mirror_tcb(
            mirror
                .get(field)
                .with_context(|| format!("SNP mirror lacks {field}"))?,
            field,
            *tcb,
        )?;
    }
    Ok(())
}

/// Full SNP appraisal of `evidence`: parse the AMD-signed `raw_report`, verify
/// the root-anchored chain and report signature, enforce guest policy, VMPL and
/// report version, and cross-check the committed `report_data` against
/// `quote_report_data`. Returns the measured registers for the caller to match
/// against its reference.
///
/// `quote_report_data` is the `evidence.quote_report_data` field (base64, 64
/// bytes) — when present it must equal the report's `report_data` (anti-swap).
///
/// # Errors
///
/// Fails closed on every appraisal gate: an unparseable `raw_report`, a
/// `cert_chain` that does not anchor to AMD's root for the report's generation,
/// holds a certificate outside its validity at `now`, or does not verify
/// ARK→ASK→VCEK, a report signature that does not verify against the VCEK over
/// the served bytes, `DEBUG` or `MIGRATE_MA` allowed, nonzero VMPL, a report
/// version outside 3..=5, a VCEK issued for another chip or firmware level than
/// the report's, SEV firmware below the AMD-SB-3059 level or without its
/// mitigation, a malformed policy field, or a `quote_report_data` that does
/// not match the committed `report_data`. Any error means the evidence is
/// untrusted and no measurements are returned.
pub fn verify_snp(
    evidence: &SnpEvidence,
    quote_report_data: Option<&str>,
    now: DateTime<Utc>,
) -> Result<SnpMeasurements> {
    let bytes = evidence.raw_report.as_slice();
    let report: AttestationReport =
        ByteParser::from_bytes(bytes).map_err(|e| anyhow::anyhow!("parse SNP raw_report: {e}"))?;
    // The generation only selects which AMD root the chain must end in; the
    // report it is read from is authenticated by the signature check below.
    let generation = Generation::of(&report)?;
    let intermediate = verify_anchored_chain(&evidence.cert_chain, generation, now)?;
    verify_report_signature(bytes, &intermediate.vcek_der)?;
    enforce_post_auth(&report, &intermediate.vcek_der, generation)?;
    check_report_mirror(&evidence.report_mirror, &report)?;

    // Only after verification, derive measured registers and policy through
    // sev's typed parser. The unsigned JSON report mirror is never consulted.
    let report_data = report.report_data;
    let measurement = report.measurement;
    let host_data = report.host_data;
    let policy = u64::from_le_bytes(
        report
            .policy
            .to_bytes()
            .context("encode parsed SNP guest policy")?,
    );

    // Cross-check: the committed report_data must equal evidence.quote_report_data.
    if let Some(qrd) = quote_report_data {
        let qrd = decode_b64(qrd).context("decode evidence.quote_report_data")?;
        ensure!(
            qrd.as_slice() == report_data,
            "SNP report_data does not match evidence.quote_report_data"
        );
    }

    Ok(SnpMeasurements {
        report_data,
        measurement,
        host_data,
        policy,
        report,
        chip_id: report.chip_id,
        current_tcb: report.current_tcb,
        platform_info: report.plat_info,
        intermediate,
        evidence: evidence.clone(),
    })
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "test fixtures intentionally fail hard on malformed local values"
    )]

    use sev::certs::snp::builtin;

    use super::*;
    use crate::kubetee_verify::binding;

    // Synthetic mutations below exercise only the private post-authentication
    // policy seam on parsed copies of the genuine report. They are not genuine
    // signed negative fixtures; the production caller authenticates first.
    #[test]
    fn post_authentication_policy_accepts_the_current_normal_fixture() {
        let report = live_report();
        assert_eq!(report.version, 5);
        assert_eq!(report.vmpl, 0);
        assert!(!report.policy.debug_allowed());
        assert!(!report.policy.migrate_ma_allowed());
        assert_eq!(
            u64::from_le_bytes(report.policy.to_bytes().unwrap()),
            0x30000
        );
        enforce_post_auth_policy(&report).unwrap();
    }

    #[test]
    fn post_authentication_policy_rejects_debug_allowed_at_abi_bit_19() {
        let mut report = live_report();
        assert!(!report.policy.debug_allowed());
        report.policy.set_debug_allowed(true);
        assert!(report.policy.debug_allowed());
        assert_eq!(
            u64::from_le_bytes(report.policy.to_bytes().unwrap()),
            0xb0000,
            "the parsed fixture policy is 0x30000; DEBUG_ALLOWED adds bit 19"
        );
        let error = enforce_post_auth_policy(&report).unwrap_err();
        assert_eq!(error.to_string(), "SNP guest policy has DEBUG_ALLOWED set");
    }

    #[test]
    fn post_authentication_policy_rejects_migrate_ma_allowed() {
        let mut report = live_report();
        report.policy.set_migrate_ma_allowed(true);
        assert!(report.policy.migrate_ma_allowed());
        let error = enforce_post_auth_policy(&report).unwrap_err();
        assert_eq!(
            error.to_string(),
            "SNP guest policy has MIGRATE_MA_ALLOWED set"
        );
    }

    #[test]
    fn post_authentication_policy_rejects_vmpl_1() {
        let mut report = live_report();
        report.vmpl = 1;
        let error = enforce_post_auth_policy(&report).unwrap_err();
        assert_eq!(error.to_string(), "SNP report VMPL is 1, expected 0");
    }

    #[test]
    fn post_authentication_policy_rejects_report_versions_2_and_6() {
        for version in [2, 6] {
            let mut report = live_report();
            report.version = version;
            let error = enforce_post_auth_policy(&report).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("SNP report version is {version}, expected 3..=5")
            );
        }
    }

    #[test]
    fn an_authenticated_report_must_match_the_vcek_it_verified_under() {
        let vcek = live_snp()
            .cert_chain
            .into_iter()
            .find(|entry| entry.cert_type == "VCEK")
            .unwrap()
            .der;
        enforce_post_auth(&live_report(), &vcek, Generation::Genoa).unwrap();
        let mut report = live_report();
        report.reported_tcb.snp += 1;
        let error = enforce_post_auth(&report, &vcek, Generation::Genoa).unwrap_err();
        assert_eq!(
            error.to_string(),
            "VCEK was issued for SNP firmware 30, the report claims 31"
        );
    }

    #[test]
    fn an_authenticated_report_must_be_at_the_firmware_floor() {
        let vcek = live_snp()
            .cert_chain
            .into_iter()
            .find(|entry| entry.cert_type == "VCEK")
            .unwrap()
            .der;
        // The launch level is not in the VCEK, so only the floor refuses this.
        let mut report = live_report();
        report.launch_tcb.snp = 0x1d;
        let error = enforce_post_auth(&report, &vcek, Generation::Genoa).unwrap_err();
        assert_eq!(
            error.to_string(),
            "SNP launch TCB is below AMD's Genoa minimum TCB[SNP] 0x1e"
        );
    }

    /// Recorded from the same gateway before its hosts took the AMD-SB-3059
    /// firmware. Everything about it is genuine — AMD's chain, the report
    /// signature, the v2 binding — and it is refused for its firmware alone.
    #[test]
    fn genuine_evidence_from_firmware_below_the_floor_is_refused() {
        let root: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/kubetee/snp/v2-snp-below-floor.json"
        ))
        .unwrap();
        let snp = parse_snp(&root["evidence"]["snp"]).unwrap();
        let quote_report_data = root["evidence"]["quote_report_data"].as_str().unwrap();
        let error = verify_snp(&snp, Some(quote_report_data), recorded_at()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "SNP launch TCB is below AMD's Genoa minimum TCB[SNP] 0x1e"
        );
    }

    #[test]
    fn decode_b64_accepts_wrapped_urlsafe_and_standard() {
        let raw = [7u8; 32];
        for encode in [
            STANDARD.encode(raw),
            URL_SAFE_NO_PAD.encode(raw),
            format!(
                "{}\n{}\n",
                &STANDARD.encode(raw)[..16],
                &STANDARD.encode(raw)[16..]
            ),
        ] {
            assert_eq!(decode_b64(&encode).unwrap(), raw);
        }
    }

    #[test]
    fn a_malformed_snp_node_fails_closed() {
        let empty = serde_json::json!({});
        assert!(parse_snp(&empty).is_err());
        // A missing schema or a stale digest must not mask the length check.
        let mut root = live_root();
        let short = &mut root["evidence"]["snp"];
        let bytes = [0u8; 10];
        short["raw_report"] = STANDARD.encode(bytes).into();
        short["raw_report_sha256"] = hex::encode(sha2::Sha256::digest(bytes)).into();
        let error = parse_snp(short).unwrap_err();
        assert_eq!(
            error.to_string(),
            "evidence.snp.raw_report is 10 bytes, expected 1184"
        );
    }

    #[test]
    fn report_mirror_does_not_duplicate_the_decoded_chain_and_raw_report() {
        let root = live_root();
        let node = &root["evidence"]["snp"];
        let parsed = parse_snp(node).unwrap();
        assert_eq!(
            parsed.report_mirror.as_ref(),
            node["attestation_report"].as_object().unwrap()
        );
        assert!(Arc::ptr_eq(
            &parsed.report_mirror,
            &parsed.clone().report_mirror
        ));
    }

    // ---- Golden v2 SNP evidence (captured live from llm.kubetee.ai) ----
    //
    // `v2-snp-live.json` is one complete `GET /v1/attestation` response from
    // the AMD SEV-SNP gateway (pod `litellm-6fd7f67bd6-fmx88`, 2026-12-01). It
    // carries genuinely AMD-signed hardware evidence (VCEK/ASK/ARK + a 1184-byte
    // report) bound to a `kubetee.attestation.v2` report_data. The tests below
    // pin that the full appraisal PASSES and that every tamper FAILS CLOSED —
    // this is the proof that the SNP path verifies real evidence, not synthetic
    // bytes. (The report/signature are immutable hardware evidence, so the
    // fixture is stable across boots; the v2 binding is re-derived below.)

    const V2_SNP_LIVE: &str = include_str!("../../tests/fixtures/kubetee/snp/v2-snp-live.json");

    fn live_root() -> serde_json::Value {
        serde_json::from_str(V2_SNP_LIVE).unwrap()
    }

    fn live_snp() -> SnpEvidence {
        parse_snp(&live_root()["evidence"]["snp"]).unwrap()
    }

    fn live_report() -> AttestationReport {
        ByteParser::from_bytes(&live_snp().raw_report).unwrap()
    }

    /// An instant inside the validity of every recorded certificate.
    fn recorded_at() -> DateTime<Utc> {
        "2026-12-02T00:00:00Z".parse().unwrap()
    }

    fn live_qrd() -> String {
        live_root()["evidence"]["quote_report_data"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// The report's `report_data` (bytes 0x50..0x90) is exactly the
    /// `kubetee.attestation.v2` binding for the bound per-boot key + nonce +
    /// context, and the context ends in the digest of the served keyset. This
    /// is the crux of "proving V2": the AMD-signed report commits to the key,
    /// the nonce, and — through the context — the keyset naming the TLS key.
    #[test]
    fn the_report_data_is_the_v2_binding_of_the_served_key_nonce_and_keyset() {
        let root = live_root();
        let statement: serde_json::Value =
            serde_json::from_str(root["bindings"]["report_data_statement"].as_str().unwrap())
                .unwrap();
        assert_eq!(statement["purpose"], binding::PURPOSE);
        let context = statement["context"].as_str().unwrap();
        let keyset_digest = binding::keyset_digest(&root["keyset"]).unwrap();
        assert_eq!(context, binding::keyset_context(&keyset_digest));
        let pkix =
            binding::decode_pkix_pubkey(statement["pkix_pubkey_b64url"].as_str().unwrap()).unwrap();
        let nonce = binding::bytes_from_hex32(statement["nonce"].as_str().unwrap()).unwrap();
        let expected = binding::report_data_v2(&pkix, &nonce, context).unwrap();
        let snp = live_snp();
        let m = verify_snp(&snp, Some(&live_qrd()), recorded_at()).unwrap();
        assert_eq!(
            m.report_data, expected,
            "AMD report_data must commit the v2 binding of the served key/nonce/context"
        );
        // And it must be the SHA-384(tag||framed(pkix)||framed(nonce)||framed(context)).
        assert_ne!(
            m.report_data,
            binding::report_data_v2(&pkix, &nonce, "another-context").unwrap(),
            "a different context must derive a different report_data"
        );
        // The same evidence beside a keyset naming another TLS key: the
        // context that keyset requires derives a report data AMD never signed.
        let mut other_keyset = root["keyset"].clone();
        other_keyset["tls_public_keys"][0]["spki_sha256"] = "00".repeat(32).into();
        let other_context =
            binding::keyset_context(&binding::keyset_digest(&other_keyset).unwrap());
        assert_ne!(
            m.report_data,
            binding::report_data_v2(&pkix, &nonce, &other_context).unwrap(),
            "a keyset naming another TLS key must derive a different report_data"
        );
    }

    #[test]
    fn the_live_snp_evidence_appraises_to_the_pinned_measurements() {
        let snp = live_snp();
        let m = verify_snp(&snp, Some(&live_qrd()), recorded_at()).unwrap();
        assert_eq!(
            hex::encode(m.measurement),
            "20f0e183b7844cc835118d804699ab8b6cdab297414d8f54d70331378ff0d7fdd8a7548a0253ba561bec21e13a0dcc67"
        );
        assert_eq!(
            hex::encode(m.host_data),
            "89e2e8860783dfb5d9469df4f82549c7d0bdb8f3cc92a99fb7bdae376c94e9ff"
        );
        assert_eq!(m.policy, 0x30000);
        assert_eq!(m.report, live_report());
        assert_eq!(m.chip_id, live_report().chip_id);
        assert_eq!(m.current_tcb, live_report().current_tcb);
        assert_eq!(m.platform_info, live_report().plat_info);
        assert_eq!(m.intermediate.generation, Generation::Genoa);
        assert_eq!(
            m.intermediate.ask_der,
            live_snp()
                .cert_chain
                .into_iter()
                .find(|entry| entry.cert_type == "ASK")
                .unwrap()
                .der
        );
        assert_eq!(m.evidence.raw_report, live_snp().raw_report);
        assert!(m.platform_info.alias_check_complete());
        assert!(!live_report().policy.debug_allowed());
    }

    #[test]
    fn a_forged_self_signed_ark_is_rejected() {
        let mut snp = live_snp();
        let ask_der = snp
            .cert_chain
            .iter()
            .find(|e| e.cert_type == "ASK")
            .unwrap()
            .der
            .clone();
        snp.cert_chain
            .iter_mut()
            .find(|e| e.cert_type == "ARK")
            .unwrap()
            .der = ask_der;
        let error = verify_snp(&snp, Some(&live_qrd()), recorded_at()).unwrap_err();
        assert_eq!(error.to_string(), "SNP ARK is not AMD's Genoa root");
    }

    #[test]
    fn a_wrong_generation_root_is_rejected() {
        let mut snp = live_snp();
        let milan_ark = Certificate::from_pem(builtin::milan::ARK).unwrap();
        snp.cert_chain
            .iter_mut()
            .find(|e| e.cert_type == "ARK")
            .unwrap()
            .der = milan_ark.to_der().unwrap();
        // A genuine AMD root, for a generation the report is not from.
        let error = verify_snp(&snp, Some(&live_qrd()), recorded_at()).unwrap_err();
        assert_eq!(error.to_string(), "SNP ARK is not AMD's Genoa root");
    }

    #[test]
    fn a_chain_outside_its_validity_period_is_refused() {
        let snp = live_snp();
        for (instant, certificate) in [
            ("2026-11-30T22:57:12Z", "VCEK"),
            ("2033-11-30T22:57:14Z", "VCEK"),
            ("2047-01-26T15:34:38Z", "ARK"),
        ] {
            let error = verify_snp(&snp, Some(&live_qrd()), instant.parse().unwrap()).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("SNP {certificate} certificate is not valid at {instant}")
            );
        }
    }

    #[test]
    fn a_debug_policy_mutation_breaks_the_signature_before_policy_appraisal() {
        // This raw signed-byte mutation exercises signature authentication only:
        // it is not a valid signed debug report or a post-authentication policy
        // test. The synthetic parsed-report policy tests above are the latter.
        let mut snp = live_snp();
        let policy = u64::from_le_bytes(snp.raw_report[POLICY].try_into().unwrap());
        snp.raw_report[POLICY].copy_from_slice(&(policy | 0x80000).to_le_bytes());
        let error = verify_snp(&snp, Some(&live_qrd()), recorded_at()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "SNP report signature does NOT verify against the VCEK"
        );
    }

    #[test]
    fn a_tampered_report_breaks_the_hardware_signature() {
        // The VCEK signs the first 0x2a0 bytes; the `measurement` (0x90) is
        // inside that signed region, so a single flipped byte must break the
        // ECDSA verify. (Trailing bytes past 0x2a0 — the signature/reserved —
        // are not signed, which is exactly why the check is on the signed
        // body, not the whole 1184 bytes.)
        let mut snp = live_snp();
        snp.raw_report[MEASUREMENT.start] ^= 0x01;
        let error = verify_snp(&snp, Some(&live_qrd()), recorded_at()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "SNP report signature does NOT verify against the VCEK"
        );
        // The unsigned tail is not covered by the signature; it holds the
        // signature/reserved fields the appraiser never reads. Flipping a tail
        // byte must not affect the appraised measurement (only the signed body
        // is enforced).
        let mut tail = live_snp();
        let last = tail.raw_report.len() - 1;
        tail.raw_report[last] ^= 0x01;
        let tail_m = verify_snp(&tail, Some(&live_qrd()), recorded_at()).unwrap();
        let clean_m = verify_snp(&live_snp(), Some(&live_qrd()), recorded_at()).unwrap();
        assert_eq!(
            tail_m.measurement, clean_m.measurement,
            "the unsigned tail is inert: only the signed body is appraised"
        );
    }

    #[test]
    fn a_changed_reserved_byte_in_the_signed_body_breaks_the_signature() {
        // The four reserved bytes of each TCB version are signed but have no
        // typed field, so a signature check on a re-encoding of the parsed
        // report cannot see them: current, reported, committed, launch.
        for offset in [0x3a, 0x182, 0x1e2, 0x1f2] {
            let mut snp = live_snp();
            assert_eq!(snp.raw_report[offset], 0, "offset {offset:#x} is reserved");
            snp.raw_report[offset] = 0x01;
            let error = verify_snp(&snp, Some(&live_qrd()), recorded_at()).unwrap_err();
            assert_eq!(
                error.to_string(),
                "SNP report signature does NOT verify against the VCEK",
                "offset {offset:#x}"
            );
        }
    }

    #[test]
    fn a_swapped_report_data_is_rejected_by_the_cross_check() {
        // The signature covers the committed report_data, so a mismatching
        // `quote_report_data` must be caught (and the report re-signing is
        // impossible without the VCEK).
        let snp = live_snp();
        let other = STANDARD.encode([0u8; 64]);
        assert!(verify_snp(&snp, Some(&other), recorded_at()).is_err());
    }

    #[test]
    fn an_empty_cert_chain_fails_closed() {
        let mut snp = live_snp();
        snp.cert_chain.clear();
        assert!(verify_snp(&snp, Some(&live_qrd()), recorded_at()).is_err());
    }
}
