//! AMD platform appraisal of an SEV-SNP report, apart from its signature.
//!
//! [`evidence_snp`](super::evidence_snp) proves that AMD's chain signed a
//! report. That alone says nothing about the firmware the report was made
//! on: `sev`'s verification checks the chain and the signature, and the VCEK
//! arrives from the gateway. The checks here close that:
//!
//!   1. the processor generation is read from the report, and decides which
//!      AMD root the chain must end in;
//!   2. the VCEK must be the key AMD issued for this chip at the firmware
//!      level the report claims — AMD writes both into the VCEK's own
//!      extensions, under its signature;
//!   3. every certificate in the chain must be inside its validity period.
//!
//! The checks follow the ones in the earlier SEV-SNP verifier (#428), without
//! its second fetch of the VCEK from AMD's key server: the served VCEK is
//! already authenticated by the pinned chain, so its extensions are AMD's
//! statement whichever way it reached us.

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use sev::certs::snp::builtin::{genoa, milan, turin};
use sev::firmware::guest::AttestationReport;
use x509_parser::asn1_rs::{FromDer as _, Integer, OctetString, Oid};
use x509_parser::certificate::X509Certificate;
use x509_parser::parse_x509_certificate;
use x509_parser::time::ASN1Time;

/// AMD's VCEK certificate extensions (SEV-SNP VCEK specification, 57230).
const BOOTLOADER_OID: &str = "1.3.6.1.4.1.3704.1.3.1";
const TEE_OID: &str = "1.3.6.1.4.1.3704.1.3.2";
const SNP_OID: &str = "1.3.6.1.4.1.3704.1.3.3";
const MICROCODE_OID: &str = "1.3.6.1.4.1.3704.1.3.8";
const FMC_OID: &str = "1.3.6.1.4.1.3704.1.3.9";
const HWID_OID: &str = "1.3.6.1.4.1.3704.1.4";

/// The subject common name AMD gives a chip-unique endorsement key. A VLEK
/// (`SEV-VLEK`) is issued to a cloud provider, not to a chip, and is not
/// accepted.
const VCEK_COMMON_NAME: &str = "SEV-VCEK";

/// The processor generation a report came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Generation {
    Milan,
    Genoa,
    Turin,
}

impl Generation {
    /// Read the generation from the report's CPU family and model.
    ///
    /// # Errors
    ///
    /// Returns an error when the report carries no family or model (reports
    /// before version 3), or names one outside Milan, Genoa and Turin.
    pub(crate) fn of(report: &AttestationReport) -> Result<Self> {
        let family = report
            .cpuid_fam_id
            .context("SNP report names no CPU family")?;
        let model = report
            .cpuid_mod_id
            .context("SNP report names no CPU model")?;
        match (family, model) {
            (0x19, 0x00..=0x0f) => Ok(Self::Milan),
            (0x19, 0x10..=0x1f | 0xa0..=0xaf) => Ok(Self::Genoa),
            (0x1a, 0x00..=0x11) => Ok(Self::Turin),
            _ => bail!("SNP report is from an unsupported AMD family {family:#x} model {model:#x}"),
        }
    }

    /// AMD's root certificate (PEM) for this generation.
    pub(crate) fn ark_pem(self) -> &'static [u8] {
        match self {
            Self::Milan => milan::ARK,
            Self::Genoa => genoa::ARK,
            Self::Turin => turin::ARK,
        }
    }

    /// Turin adds a fifth firmware component, and shortens the chip ID.
    fn is_turin(self) -> bool {
        matches!(self, Self::Turin)
    }
}

impl std::fmt::Display for Generation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Milan => "Milan",
            Self::Genoa => "Genoa",
            Self::Turin => "Turin",
        })
    }
}

/// Check that `der`, the certificate named `name`, is inside its validity
/// period at `now`.
///
/// # Errors
///
/// Returns an error when the certificate does not parse, or `now` is before
/// its `notBefore` or after its `notAfter`.
pub(crate) fn ensure_valid_at(name: &str, der: &[u8], now: DateTime<Utc>) -> Result<()> {
    let certificate = parse(name, der)?;
    let instant = ASN1Time::from_timestamp(now.timestamp())
        .map_err(|error| anyhow::anyhow!("time {now} is outside the X.509 range: {error}"))?;
    ensure!(
        certificate.validity().is_valid_at(instant),
        "SNP {name} certificate is not valid at {}",
        now.format("%Y-%m-%dT%H:%M:%SZ")
    );
    Ok(())
}

fn parse<'a>(name: &str, der: &'a [u8]) -> Result<X509Certificate<'a>> {
    let (rest, certificate) = parse_x509_certificate(der)
        .map_err(|error| anyhow::anyhow!("parse SNP {name} certificate: {error}"))?;
    ensure!(rest.is_empty(), "SNP {name} certificate has trailing bytes");
    Ok(certificate)
}

/// The bytes of the extension `oid`, which a VCEK carries exactly once.
fn extension<'a>(certificate: &'a X509Certificate<'a>, oid: &str) -> Result<&'a [u8]> {
    let parsed: Oid = oid
        .parse()
        .map_err(|_| anyhow::anyhow!("malformed extension OID {oid}"))?;
    Ok(certificate
        .get_extension_unique(&parsed)
        .map_err(|error| anyhow::anyhow!("VCEK extension {oid}: {error}"))?
        .with_context(|| format!("VCEK has no extension {oid}"))?
        .value)
}

/// A firmware level from a VCEK extension: a DER INTEGER that fits a byte.
fn level(certificate: &X509Certificate<'_>, oid: &str) -> Result<u8> {
    let (rest, integer) = Integer::from_der(extension(certificate, oid)?)
        .map_err(|error| anyhow::anyhow!("VCEK extension {oid} is not an INTEGER: {error}"))?;
    ensure!(rest.is_empty(), "VCEK extension {oid} has trailing bytes");
    integer
        .as_u8()
        .map_err(|error| anyhow::anyhow!("VCEK extension {oid} is not a byte: {error}"))
}

/// The chip ID from a VCEK: the raw bytes, or the same wrapped in a DER
/// OCTET STRING, as AMD has issued both.
fn chip_id<'a>(certificate: &'a X509Certificate<'a>, length: usize) -> Result<&'a [u8]> {
    let value = extension(certificate, HWID_OID)?;
    if value.len() == length {
        return Ok(value);
    }
    let (rest, octets) = OctetString::from_der(value)
        .map_err(|error| anyhow::anyhow!("VCEK chip ID is not an OCTET STRING: {error}"))?;
    ensure!(
        rest.is_empty() && octets.as_ref().len() == length,
        "VCEK chip ID is not {length} bytes"
    );
    let offset = value.len() - length;
    Ok(&value[offset..])
}

/// Check that `vcek_der` is the endorsement key AMD issued for the chip and
/// the firmware level `report` claims.
///
/// Call it only for a report whose signature verified under this VCEK, and
/// a VCEK that chained to the pinned AMD root: the extensions compared here
/// are trusted because AMD signed them.
///
/// # Errors
///
/// Returns an error when the certificate is not a VCEK, names another chip,
/// or was issued for a firmware level other than the report's
/// `reported_tcb`.
pub(crate) fn ensure_vcek_issued_for(
    vcek_der: &[u8],
    report: &AttestationReport,
    generation: Generation,
) -> Result<()> {
    let vcek = parse("VCEK", vcek_der)?;
    let names: Vec<&str> = vcek
        .subject()
        .iter_common_name()
        .map(|name| name.as_str().unwrap_or_default())
        .collect();
    ensure!(
        names == [VCEK_COMMON_NAME],
        "SNP endorsement key subject is {:?}, expected {VCEK_COMMON_NAME:?}",
        names.join(",")
    );

    // SEV-SNP VCEK specification (57230) section 3.1: the chip ID is 64
    // bytes, and on Turin the first 8 of the report's.
    let reported_chip: &[u8] = if generation.is_turin() {
        &report.chip_id[..8]
    } else {
        &report.chip_id
    };
    ensure!(
        chip_id(&vcek, reported_chip.len())? == reported_chip,
        "VCEK was issued for another chip than the report's"
    );

    let claimed = &report.reported_tcb;
    let fmc = if generation.is_turin() {
        Some((
            "FMC",
            FMC_OID,
            claimed.fmc.context("SNP report names no FMC level")?,
        ))
    } else {
        None
    };
    let components = [
        Some((
            "boot loader",
            BOOTLOADER_OID,
            claimed
                .bootloader
                .context("SNP report names no boot loader level")?,
        )),
        Some(("TEE", TEE_OID, claimed.tee)),
        Some(("SNP firmware", SNP_OID, claimed.snp)),
        Some((
            "microcode",
            MICROCODE_OID,
            claimed
                .microcode
                .context("SNP report names no microcode level")?,
        )),
        fmc,
    ];
    for (name, oid, reported) in components.into_iter().flatten() {
        let issued = level(&vcek, oid)?;
        ensure!(
            issued == reported,
            "VCEK was issued for {name} {issued}, the report claims {reported}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "test fixtures intentionally fail hard on malformed local values"
    )]

    use sev::parser::ByteParser;

    use super::*;
    use crate::kubetee_verify::evidence_snp::{parse_snp, SnpEvidence};

    const V2_SNP_LIVE: &str = include_str!("../../tests/fixtures/kubetee/snp/v2-snp-live.json");

    fn recorded() -> SnpEvidence {
        let root: serde_json::Value = serde_json::from_str(V2_SNP_LIVE).unwrap();
        parse_snp(&root["evidence"]["snp"]).unwrap()
    }

    fn recorded_report() -> AttestationReport {
        ByteParser::from_bytes(&recorded().raw_report).unwrap()
    }

    fn recorded_certificate(kind: &str) -> Vec<u8> {
        recorded()
            .cert_chain
            .into_iter()
            .find(|entry| entry.cert_type == kind)
            .unwrap()
            .der
    }

    fn at(time: &str) -> DateTime<Utc> {
        time.parse().unwrap()
    }

    // The tests below change fields of a parsed copy of the recorded report.
    // Such a report carries no valid signature; in production these checks
    // run only after the signature has verified.

    #[test]
    fn the_generation_is_read_from_the_cpu_family_and_model() {
        assert_eq!(
            Generation::of(&recorded_report()).unwrap(),
            Generation::Genoa
        );
        for (family, model, expected) in [
            (0x19, 0x00, Generation::Milan),
            (0x19, 0x0f, Generation::Milan),
            (0x19, 0x10, Generation::Genoa),
            (0x19, 0x1f, Generation::Genoa),
            (0x19, 0xa0, Generation::Genoa),
            (0x19, 0xaf, Generation::Genoa),
            (0x1a, 0x00, Generation::Turin),
            (0x1a, 0x11, Generation::Turin),
        ] {
            let mut report = recorded_report();
            report.cpuid_fam_id = Some(family);
            report.cpuid_mod_id = Some(model);
            assert_eq!(
                Generation::of(&report).unwrap(),
                expected,
                "{family:#x}/{model:#x}"
            );
        }
    }

    #[test]
    fn a_report_from_an_unlisted_or_unnamed_cpu_has_no_generation() {
        for (family, model) in [(0x19, 0x20), (0x19, 0xb0), (0x1a, 0x12), (0x17, 0x31)] {
            let mut report = recorded_report();
            report.cpuid_fam_id = Some(family);
            report.cpuid_mod_id = Some(model);
            assert_eq!(
                Generation::of(&report).unwrap_err().to_string(),
                format!(
                    "SNP report is from an unsupported AMD family {family:#x} model {model:#x}"
                )
            );
        }
        let mut unnamed = recorded_report();
        unnamed.cpuid_fam_id = None;
        assert_eq!(
            Generation::of(&unnamed).unwrap_err().to_string(),
            "SNP report names no CPU family"
        );
        let mut unnamed = recorded_report();
        unnamed.cpuid_mod_id = None;
        assert_eq!(
            Generation::of(&unnamed).unwrap_err().to_string(),
            "SNP report names no CPU model"
        );
    }

    #[test]
    fn the_recorded_vcek_is_the_key_amd_issued_for_the_recorded_report() {
        ensure_vcek_issued_for(
            &recorded_certificate("VCEK"),
            &recorded_report(),
            Generation::Genoa,
        )
        .unwrap();
    }

    /// A report signed by a key at one firmware level cannot claim another:
    /// AMD's extensions in the VCEK name the level the key belongs to.
    #[test]
    fn a_report_claiming_another_firmware_level_than_its_vcek_is_refused() {
        let vcek = recorded_certificate("VCEK");
        let refused = |report: &AttestationReport| {
            ensure_vcek_issued_for(&vcek, report, Generation::Genoa)
                .unwrap_err()
                .to_string()
        };

        let mut report = recorded_report();
        report.reported_tcb.snp += 2;
        assert_eq!(
            refused(&report),
            "VCEK was issued for SNP firmware 28, the report claims 30"
        );

        let mut report = recorded_report();
        report.reported_tcb.microcode = Some(89);
        assert_eq!(
            refused(&report),
            "VCEK was issued for microcode 88, the report claims 89"
        );

        let mut report = recorded_report();
        report.reported_tcb.bootloader = Some(13);
        assert_eq!(
            refused(&report),
            "VCEK was issued for boot loader 12, the report claims 13"
        );

        let mut report = recorded_report();
        report.reported_tcb.tee = 1;
        assert_eq!(
            refused(&report),
            "VCEK was issued for TEE 0, the report claims 1"
        );

        let mut report = recorded_report();
        report.reported_tcb.microcode = None;
        assert_eq!(refused(&report), "SNP report names no microcode level");
    }

    #[test]
    fn a_vcek_for_another_chip_is_refused() {
        let mut report = recorded_report();
        report.chip_id[63] ^= 0x01;
        assert_eq!(
            ensure_vcek_issued_for(&recorded_certificate("VCEK"), &report, Generation::Genoa)
                .unwrap_err()
                .to_string(),
            "VCEK was issued for another chip than the report's"
        );
    }

    #[test]
    fn a_certificate_that_is_not_a_vcek_is_refused() {
        // The ASK is a genuine AMD certificate with the wrong subject.
        assert_eq!(
            ensure_vcek_issued_for(
                &recorded_certificate("ASK"),
                &recorded_report(),
                Generation::Genoa
            )
            .unwrap_err()
            .to_string(),
            "SNP endorsement key subject is \"SEV-Genoa\", expected \"SEV-VCEK\""
        );
    }

    /// The recorded VCEK is valid from 2026-11-26T16:23:17Z for seven years.
    #[test]
    fn a_certificate_is_refused_outside_its_validity_period() {
        let vcek = recorded_certificate("VCEK");
        ensure_valid_at("VCEK", &vcek, at("2026-11-26T16:23:17Z")).unwrap();
        ensure_valid_at("VCEK", &vcek, at("2033-11-26T16:23:17Z")).unwrap();
        assert_eq!(
            ensure_valid_at("VCEK", &vcek, at("2026-11-26T16:23:16Z"))
                .unwrap_err()
                .to_string(),
            "SNP VCEK certificate is not valid at 2026-11-26T16:23:16Z"
        );
        assert_eq!(
            ensure_valid_at("VCEK", &vcek, at("2033-11-26T16:23:18Z"))
                .unwrap_err()
                .to_string(),
            "SNP VCEK certificate is not valid at 2033-11-26T16:23:18Z"
        );
        assert!(ensure_valid_at("VCEK", b"not a certificate", at("2027-01-01T00:00:00Z")).is_err());
    }
}
