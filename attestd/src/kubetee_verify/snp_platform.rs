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
//!   3. every certificate in the chain must be inside its validity period;
//!   4. the SEV firmware must be at or above the level AMD published for
//!      AMD-SB-3059, with that bulletin's mitigation verified by the firmware.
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

    /// The lowest `TCB[SNP]` AMD-SB-3059 (CVE-2026-0462) lists as mitigated.
    const fn sb_3059_snp_floor(self) -> u8 {
        match self {
            Self::Milan => 0x1f,
            Self::Genoa => 0x1e,
            Self::Turin => 0x08,
        }
    }

    /// The mitigation-vector bit AMD-SB-3059 assigns to its fix.
    const fn sb_3059_mitigation_bit(self) -> u32 {
        match self {
            Self::Milan => 8,
            Self::Genoa => 6,
            Self::Turin => 12,
        }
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
/// period at `now` and return its `notAfter` deadline.
///
/// # Errors
///
/// Returns an error when the certificate does not parse, `now` is before its
/// `notBefore` or after its `notAfter`, or its deadline is outside chrono's
/// range.
pub(crate) fn ensure_valid_at(name: &str, der: &[u8], now: DateTime<Utc>) -> Result<DateTime<Utc>> {
    let certificate = parse(name, der)?;
    let instant = ASN1Time::from_timestamp(now.timestamp())
        .map_err(|error| anyhow::anyhow!("time {now} is outside the X.509 range: {error}"))?;
    let validity = certificate.validity();
    ensure!(
        validity.is_valid_at(instant),
        "SNP {name} certificate is not valid at {}",
        now.format("%Y-%m-%dT%H:%M:%SZ")
    );
    DateTime::from_timestamp(validity.not_after.timestamp(), 0)
        .context("SNP certificate notAfter is outside chrono's range")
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

/// Check that `report` comes from SEV firmware at or above the AMD-SB-3059
/// level, with that bulletin's mitigation verified.
///
/// The guest must have been launched at the level, and the platform must
/// still report it. The mitigation vectors exist from report version 5; an
/// older report cannot show the mitigation and is refused.
///
/// Call it only for an authenticated report.
///
/// # Errors
///
/// Returns an error when the launch, current or reported `TCB[SNP]` is below the
/// generation's level, the report predates the mitigation vectors, or the
/// bulletin's bit is clear in the launch or current vector.
pub(crate) fn ensure_firmware_floor(
    report: &AttestationReport,
    generation: Generation,
) -> Result<()> {
    let minimum = generation.sb_3059_snp_floor();
    ensure!(
        report.launch_tcb.snp >= minimum,
        "SNP launch TCB is below AMD's {generation} minimum TCB[SNP] {minimum:#04x}"
    );
    ensure!(
        report.current_tcb.snp >= minimum,
        "SNP current TCB is below AMD's {generation} minimum TCB[SNP] {minimum:#04x}"
    );
    ensure!(
        report.reported_tcb.snp >= minimum,
        "SNP reported TCB is below AMD's {generation} minimum TCB[SNP] {minimum:#04x}"
    );

    ensure!(
        report.version >= 5,
        "SNP report version {} lacks AMD-SB-3059 mitigation vectors",
        report.version
    );
    let launch = report
        .launch_mit_vector
        .context("SNP report lacks launch_mit_vector")?;
    let current = report
        .current_mit_vector
        .context("SNP report lacks current_mit_vector")?;
    // SEV-SNP ABI section 3.5: the vectors are the mitigations the firmware
    // has verified, kept apart from TCB[SNP].
    let bit = generation.sb_3059_mitigation_bit();
    let mask = 1_u64 << bit;
    ensure!(
        launch & mask != 0,
        "AMD-SB-3059 mitigation bit {bit} is absent from launch_mit_vector"
    );
    ensure!(
        current & mask != 0,
        "AMD-SB-3059 mitigation bit {bit} is absent from current_mit_vector"
    );
    Ok(())
}

/// AMD-SB-3015 alias detection must have completed since reset. Read the bit
/// through sev's accessor on the authenticated report, never a JSON mirror.
pub(crate) fn ensure_alias_check_complete(report: &AttestationReport) -> Result<()> {
    ensure!(
        report.plat_info.alias_check_complete(),
        "SNP PLATFORM_INFO.ALIAS_CHECK_COMPLETE is not set"
    );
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
    /// Recorded from the same gateway before its hosts took the AMD-SB-3059
    /// firmware: genuine evidence, `TCB[SNP]` 28, mitigation bit clear.
    const V2_SNP_BELOW_FLOOR: &str =
        include_str!("../../tests/fixtures/kubetee/snp/v2-snp-below-floor.json");

    fn evidence(fixture: &str) -> SnpEvidence {
        let root: serde_json::Value = serde_json::from_str(fixture).unwrap();
        parse_snp(&root["evidence"]["snp"]).unwrap()
    }

    fn recorded() -> SnpEvidence {
        evidence(V2_SNP_LIVE)
    }

    fn recorded_report() -> AttestationReport {
        ByteParser::from_bytes(&recorded().raw_report).unwrap()
    }

    fn below_floor_report() -> AttestationReport {
        ByteParser::from_bytes(&evidence(V2_SNP_BELOW_FLOOR).raw_report).unwrap()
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
            "VCEK was issued for SNP firmware 30, the report claims 32"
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

    /// The recorded VCEK is valid from 2026-11-30T22:57:13Z for seven years.
    #[test]
    fn a_certificate_is_refused_outside_its_validity_period() {
        let vcek = recorded_certificate("VCEK");
        ensure_valid_at("VCEK", &vcek, at("2026-11-30T22:57:13Z")).unwrap();
        ensure_valid_at("VCEK", &vcek, at("2033-11-30T22:57:13Z")).unwrap();
        assert_eq!(
            ensure_valid_at("VCEK", &vcek, at("2026-11-30T22:57:12Z"))
                .unwrap_err()
                .to_string(),
            "SNP VCEK certificate is not valid at 2026-11-30T22:57:12Z"
        );
        assert_eq!(
            ensure_valid_at("VCEK", &vcek, at("2033-11-30T22:57:14Z"))
                .unwrap_err()
                .to_string(),
            "SNP VCEK certificate is not valid at 2033-11-30T22:57:14Z"
        );
        assert!(ensure_valid_at("VCEK", b"not a certificate", at("2027-01-01T00:00:00Z")).is_err());
    }

    #[test]
    fn the_recorded_report_is_at_the_amd_sb_3059_level() {
        let report = recorded_report();
        assert_eq!(report.reported_tcb.snp, 0x1e);
        assert_eq!(report.launch_mit_vector, Some(0x3ff));
        ensure_firmware_floor(&report, Generation::Genoa).unwrap();
    }

    #[test]
    fn alias_completion_is_required_from_the_authenticated_platform_info() {
        let report = recorded_report();
        assert!(report.plat_info.alias_check_complete());
        ensure_alias_check_complete(&report).unwrap();

        // Policy-only mutation after authentication: this parsed report has no
        // valid signature and is never represented as a signed negative fixture.
        let mut report = recorded_report();
        report.plat_info = 0_u64.into();
        assert!(!report.plat_info.alias_check_complete());
        assert!(ensure_alias_check_complete(&report).is_err());
    }

    /// Genuine evidence from the same hosts before the firmware update.
    #[test]
    fn a_report_from_firmware_below_the_level_is_refused() {
        let report = below_floor_report();
        assert_eq!(report.reported_tcb.snp, 0x1c);
        assert_eq!(
            ensure_firmware_floor(&report, Generation::Genoa)
                .unwrap_err()
                .to_string(),
            "SNP launch TCB is below AMD's Genoa minimum TCB[SNP] 0x1e"
        );
    }

    #[test]
    fn current_firmware_must_meet_the_amd_floor_independently() {
        let mut report = recorded_report();
        ensure_firmware_floor(&report, Generation::Genoa).unwrap();
        report.current_tcb.snp = 0x1d;
        let error = ensure_firmware_floor(&report, Generation::Genoa).unwrap_err();
        assert!(error.to_string().contains("current TCB"), "{error}");
    }

    #[test]
    fn the_launch_and_the_reported_level_are_both_held_to_the_floor() {
        let mut report = recorded_report();
        report.launch_tcb.snp = 0x1d;
        assert_eq!(
            ensure_firmware_floor(&report, Generation::Genoa)
                .unwrap_err()
                .to_string(),
            "SNP launch TCB is below AMD's Genoa minimum TCB[SNP] 0x1e"
        );

        let mut report = recorded_report();
        report.reported_tcb.snp = 0x1d;
        assert_eq!(
            ensure_firmware_floor(&report, Generation::Genoa)
                .unwrap_err()
                .to_string(),
            "SNP reported TCB is below AMD's Genoa minimum TCB[SNP] 0x1e"
        );
    }

    /// The level alone is not enough: the firmware must also report the
    /// bulletin's mitigation as verified, at launch and now.
    #[test]
    fn a_report_without_the_mitigation_bit_is_refused() {
        let cleared = 0x3ff & !(1_u64 << 6);

        let mut report = recorded_report();
        report.launch_mit_vector = Some(cleared);
        assert_eq!(
            ensure_firmware_floor(&report, Generation::Genoa)
                .unwrap_err()
                .to_string(),
            "AMD-SB-3059 mitigation bit 6 is absent from launch_mit_vector"
        );

        let mut report = recorded_report();
        report.current_mit_vector = Some(cleared);
        assert_eq!(
            ensure_firmware_floor(&report, Generation::Genoa)
                .unwrap_err()
                .to_string(),
            "AMD-SB-3059 mitigation bit 6 is absent from current_mit_vector"
        );
    }

    #[test]
    fn a_report_that_cannot_show_the_mitigation_is_refused() {
        let mut report = recorded_report();
        report.version = 3;
        assert_eq!(
            ensure_firmware_floor(&report, Generation::Genoa)
                .unwrap_err()
                .to_string(),
            "SNP report version 3 lacks AMD-SB-3059 mitigation vectors"
        );

        let mut report = recorded_report();
        report.launch_mit_vector = None;
        assert_eq!(
            ensure_firmware_floor(&report, Generation::Genoa)
                .unwrap_err()
                .to_string(),
            "SNP report lacks launch_mit_vector"
        );

        let mut report = recorded_report();
        report.current_mit_vector = None;
        assert_eq!(
            ensure_firmware_floor(&report, Generation::Genoa)
                .unwrap_err()
                .to_string(),
            "SNP report lacks current_mit_vector"
        );
    }

    /// AMD-SB-3059, "TCB Values for SNP Attestation" and "Mitigation Bit".
    #[test]
    fn each_generation_has_its_own_level_and_mitigation_bit() {
        for (generation, floor, bit) in [
            (Generation::Milan, 0x1f_u8, 8_u32),
            (Generation::Genoa, 0x1e, 6),
            (Generation::Turin, 0x08, 12),
        ] {
            let mut report = recorded_report();
            report.launch_tcb.snp = floor;
            report.current_tcb.snp = floor;
            report.reported_tcb.snp = floor;
            report.launch_mit_vector = Some(1_u64 << bit);
            report.current_mit_vector = Some(1_u64 << bit);
            ensure_firmware_floor(&report, generation).unwrap();

            report.reported_tcb.snp = floor - 1;
            assert_eq!(
                ensure_firmware_floor(&report, generation)
                    .unwrap_err()
                    .to_string(),
                format!(
                    "SNP reported TCB is below AMD's {generation} minimum TCB[SNP] {floor:#04x}"
                )
            );

            report.reported_tcb.snp = floor;
            report.current_mit_vector = Some(!(1_u64 << bit));
            assert_eq!(
                ensure_firmware_floor(&report, generation)
                    .unwrap_err()
                    .to_string(),
                format!("AMD-SB-3059 mitigation bit {bit} is absent from current_mit_vector")
            );
        }
    }
}
