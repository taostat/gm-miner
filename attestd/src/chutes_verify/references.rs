//! Chutes' published TDX measurement references, compiled into the image.
//!
//! The file is the verbatim body of `GET api.chutes.ai/servers/tee/measurements`
//! and must hash to [`PUBLISHED_SHA256`]; a Chutes VM release is admitted only
//! after gm commits the newer file. The current file was fetched 2026-12-30T17:32:41Z.

use std::sync::OnceLock;

use anyhow::{bail, Context, Result};
use dcap_qvl::quote::TDReport10;
use serde::Deserialize;

const PUBLISHED: &[u8] = include_bytes!("../../references/chutes/measurements-2026-12-30.json");
pub const PUBLISHED_SHA256: &str =
    "5fe31ef9ab49ea6686a397412a2318e55a76a82a02d61b5349e194fa81cf245c";

/// One measured Chutes VM release on one hardware class.
#[derive(Clone, Debug)]
pub struct Reference {
    pub version: String,
    pub name: String,
    mrtd: [u8; 48],
    rtmrs: [[u8; 48]; 4],
    /// NRAS architecture of the GPUs this hardware class carries.
    pub gpu_arch: Option<&'static str>,
    pub gpu_count: usize,
    /// Whether this release attests the workload it runs.
    pub binds_workload: bool,
}

#[derive(Deserialize)]
struct Entry {
    version: String,
    name: String,
    mrtd: String,
    runtime_rtmrs: Rtmrs,
    expected_gpus: Vec<String>,
    gpu_count: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
struct Rtmrs {
    rtmr0: String,
    rtmr1: String,
    rtmr2: String,
    rtmr3: String,
}

/// The compiled references, parsed once.
///
/// # Errors
///
/// Returns an error when the compiled file does not parse.
pub fn published() -> Result<&'static [Reference]> {
    static PARSED: OnceLock<Result<Vec<Reference>, String>> = OnceLock::new();
    PARSED
        .get_or_init(|| parse(PUBLISHED).map_err(|error| format!("{error:#}")))
        .as_deref()
        .map_err(|error| anyhow::anyhow!("compiled Chutes references: {error}"))
}

fn parse(body: &[u8]) -> Result<Vec<Reference>> {
    let entries: Vec<Entry> =
        serde_json::from_slice(body).context("decode measurement references")?;
    entries
        .into_iter()
        .map(|entry| {
            let rtmrs = [
                &entry.runtime_rtmrs.rtmr0,
                &entry.runtime_rtmrs.rtmr1,
                &entry.runtime_rtmrs.rtmr2,
                &entry.runtime_rtmrs.rtmr3,
            ];
            Ok(Reference {
                mrtd: register(&entry.mrtd)?,
                rtmrs: [
                    register(rtmrs[0])?,
                    register(rtmrs[1])?,
                    register(rtmrs[2])?,
                    register(rtmrs[3])?,
                ],
                gpu_arch: gpu_arch(&entry.expected_gpus),
                gpu_count: entry.gpu_count,
                binds_workload: binds_workload(&entry.version)?,
                version: entry.version,
                name: entry.name,
            })
        })
        .collect::<Result<_>>()
}

// sek8s hashes the workload into report_data from release 1.6.0.
fn binds_workload(version: &str) -> Result<bool> {
    let mut parts = version.split('.').map(str::parse::<u32>);
    let (Some(Ok(major)), Some(Ok(minor)), Some(Ok(_)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("VM release {version:?} is not major.minor.patch");
    };
    Ok((major, minor) >= (1, 6))
}

fn register(hex_value: &str) -> Result<[u8; 48]> {
    hex::decode(hex_value)
        .context("decode measurement register")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("measurement register is not 48 bytes"))
}

// NRAS names architectures, Chutes names GPU models; one class carries one model.
fn gpu_arch(expected_gpus: &[String]) -> Option<&'static str> {
    let mut arches = expected_gpus
        .iter()
        .map(|gpu| match gpu.to_ascii_lowercase().as_str() {
            "h100" | "h200" | "h20" => Some("HOPPER"),
            "b200" | "b300" | "pro_6000" | "rtx_pro_6000" => Some("BLACKWELL"),
            _ => None,
        });
    let first = arches.next()??;
    arches.all(|arch| arch == Some(first)).then_some(first)
}

/// The reference whose MRTD and runtime RTMR0-3 all equal the quote's.
///
/// # Errors
///
/// Returns an error when no reference matches; it names which register
/// families did match, so a new Chutes release is told apart from tampering.
pub fn match_td<'a>(references: &'a [Reference], td: &TDReport10) -> Result<&'a Reference> {
    let rtmrs = [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3];
    if let Some(reference) = references
        .iter()
        .find(|reference| reference.mrtd == td.mr_td && reference.rtmrs == rtmrs)
    {
        return Ok(reference);
    }
    if references
        .iter()
        .any(|reference| reference.mrtd == td.mr_td)
    {
        bail!(
            "MRTD {} is published but no entry with it has these runtime RTMR0-3",
            hex::encode(td.mr_td)
        );
    }
    bail!(
        "MRTD {} is not in the published Chutes references",
        hex::encode(td.mr_td)
    )
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test fixtures fail the test")]
pub(crate) mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};

    pub(crate) fn td_for(reference: &Reference) -> TDReport10 {
        let quote = include_bytes!("../../tests/fixtures/dcap/tdx_quote");
        let dcap_qvl::quote::Report::TD10(mut td) =
            dcap_qvl::quote::Quote::parse(quote).unwrap().report
        else {
            unreachable!("fixture is a TD 1.0 quote")
        };
        td.mr_td = reference.mrtd;
        [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3] = reference.rtmrs;
        td
    }

    #[test]
    fn compiled_file_is_the_published_payload() {
        assert_eq!(hex::encode(Sha256::digest(PUBLISHED)), PUBLISHED_SHA256);
        let references = published().unwrap();
        assert_eq!(references.len(), 136);
        assert!(references
            .iter()
            .all(|reference| reference.gpu_arch.is_some()));
    }

    #[test]
    fn a_quote_with_published_registers_matches_its_entry() {
        let references = published().unwrap();
        let expected = references.last().unwrap();
        let matched = match_td(references, &td_for(expected)).unwrap();
        assert_eq!(
            (&matched.version, &matched.name),
            (&expected.version, &expected.name)
        );
    }

    fn td_with(mrtd: &str, rtmrs: [&str; 4]) -> TDReport10 {
        let reference = Reference {
            version: String::new(),
            name: String::new(),
            mrtd: register(mrtd).unwrap(),
            rtmrs: rtmrs.map(|value| register(value).unwrap()),
            gpu_arch: None,
            gpu_count: 0,
            binds_workload: false,
        };
        td_for(&reference)
    }

    #[test]
    fn a_vm_1_5_0_pro_6000_quote_is_admitted() {
        let td = td_with(
            "261CE538B435E2D0E85FC97E254BC99154C507B7A8E13D59B69F8532384F1D0B\
             FAADFDDF3FCCC6E0A411203840BBEE8D",
            [
                "BACB4ABF7B19ABA4A8307EBC7244706745DE4FA627E669E7F06FD35C3303EEA1\
                 903F58DC143D27B557DA1A986E0E95F6",
                "D3A862FF47357F374FC72C7F02A480A13790D1805E24AAA8DE1F03994256625C\
                 E0F593AE35EA8F0C24D09F7DF36CB0ED",
                "E1DE99043052F3E1AB5A4463D3310B5680E851631ADF10E071B15CBD8B4D664E\
                 A435B0EC33E7F18E908DDA60734056F7",
                "9617BE835BEAC8C62093A9DB424F015F3E12651235D0101C112729E7225B7A70\
                 836A184DEE0B45F28CD190F1871AFE6E",
            ],
        );
        let matched = match_td(published().unwrap(), &td).unwrap();
        assert_eq!(matched.version, "1.5.0");
        assert!(matched.name.starts_with("8xpro_6000"), "{}", matched.name);
        assert_eq!(matched.gpu_arch, Some("BLACKWELL"));
    }

    #[test]
    fn a_vm_1_5_0_pro_6000_480g_quote_is_admitted() {
        let td = td_with(
            "261CE538B435E2D0E85FC97E254BC99154C507B7A8E13D59B69F8532384F1D0B\
             FAADFDDF3FCCC6E0A411203840BBEE8D",
            [
                "EA202D61F0A47602A099A060E8327C9787092D715A22559AA13FB1A461811D5E\
                 BFE4602A9413C23C4317A363BF7D991F",
                "D3A862FF47357F374FC72C7F02A480A13790D1805E24AAA8DE1F03994256625C\
                 E0F593AE35EA8F0C24D09F7DF36CB0ED",
                "E1DE99043052F3E1AB5A4463D3310B5680E851631ADF10E071B15CBD8B4D664E\
                 A435B0EC33E7F18E908DDA60734056F7",
                "9617BE835BEAC8C62093A9DB424F015F3E12651235D0101C112729E7225B7A70\
                 836A184DEE0B45F28CD190F1871AFE6E",
            ],
        );
        let matched = match_td(published().unwrap(), &td).unwrap();
        assert_eq!(matched.version, "1.5.0");
        assert!(matched.name.contains("numa-124c-480g"), "{}", matched.name);
        assert_eq!(matched.gpu_arch, Some("BLACKWELL"));
    }

    #[test]
    fn vm_1_6_quotes_are_admitted_and_must_bind_their_workload() {
        // MRTD and RTMR1 are the same on both releases and hardware classes.
        let mrtd = "261CE538B435E2D0E85FC97E254BC99154C507B7A8E13D59B69F8532384F1D0B\
                    FAADFDDF3FCCC6E0A411203840BBEE8D";
        let rtmr1 = "D715721ABACF639B21CDBEBC48EEC7872B0969938C40D542C005A964AA8ED4A1\
                     EFA7ED88326413C2158A45758EC30C54";
        for (version, name, arch, rtmr0, rtmr2, rtmr3) in [
            (
                "1.6.1",
                "8xpro_6000",
                "BLACKWELL",
                "4D4A2E18CB73024F719F5FE88ABF329B739CD9A01BB66736DCCEC6A0BB8C5E57\
                 B2D1D59B8A183385D500AD4C3FFAC6C6",
                "2FFD2CB173CE25B71F940EAFC0EFF4BFD7DBC9EC9A97B4E5BFA804B2261977AF\
                 AD8857D94EECF7F2D6589D6D7349B8E9",
                "5D0DAEE83876C6E9028AE83E47C2941D23591C6F9D8C2EA7A4F5FE2B47E76CFD\
                 7275EDCE9B7DE53CB3C21BEF0913B7D7",
            ),
            (
                "1.6.0",
                "8xh200",
                "HOPPER",
                "E1DF7202F45CA19AE8CA7F07567604651D7DFAEA25B907AC2880AE028CD98611\
                 3413CE213F9ED56A7D28682B8DBE75B4",
                "BF258939C66258BD1F3174DA42CA6FE306FA392864DA1F95AB3F0EFA444B2F3E\
                 28B253E5F5EDCCE3026104E458929431",
                "6656C2BAAD6AE4191F0CD49449DA57C9EB1DD1247A7B2C405B6A749CD05BC90F\
                 D8ED2FD64E6D7C591CC8011582101431",
            ),
        ] {
            let td = td_with(mrtd, [rtmr0, rtmr1, rtmr2, rtmr3]);
            let matched = match_td(published().unwrap(), &td).unwrap();
            assert_eq!(matched.version, version);
            assert!(matched.name.starts_with(name), "{}", matched.name);
            assert_eq!(matched.gpu_arch, Some(arch));
            assert!(matched.binds_workload);
        }
    }

    #[test]
    fn releases_bind_their_workload_from_1_6_0() {
        for (version, expected) in [
            ("1.5.0", false),
            ("1.5.9", false),
            ("1.6.0", true),
            ("1.10.0", true),
            ("2.0.0", true),
        ] {
            assert_eq!(binds_workload(version).unwrap(), expected, "{version}");
        }
        for malformed in ["", "1.6", "1.6.0.1", "1.6.x", "v1.6.0"] {
            assert!(binds_workload(malformed).is_err(), "{malformed}");
        }
    }

    #[test]
    fn a_vm_release_chutes_withdrew_is_rejected() {
        let td = td_with(
            "DDC6EFCDD2309E10837F8A7F64B71272B7EF003B129460410FE715BDFFFEC38C\
             7C0C1686DDDB2A23D4FD623D145E8455",
            [
                "2864B11878E8129095D62A5DD7C3E3AAE178D3A077606A825617324768F189AD\
                 05AED08376947DF92D6C75865D915CBF",
                "F858ED2AECBA4ECD29084352C6B5C6E403C0BEC89B8C852F90FA5A8CEE796FFA\
                 095518C5CD8B92C25C1856E932A95877",
                "7719F4FDE518994A5DD6767A8B8B87A38168CC0F3480E7498D4ACE99E49319BE\
                 6A7FED26C21AD43310D2D488FC68AB1C",
                "BFAC8BBE97148D00C0BC5DEA273CCD926E2415511F08F5DEDAA96D3C19E824D2\
                 BF01FAE86E8987FF509FD3AD31374A60",
            ],
        );
        let error = match_td(published().unwrap(), &td).unwrap_err();
        assert!(
            error.to_string().contains("not in the published"),
            "{error:#}"
        );
    }

    #[test]
    fn mrtd_off_the_list_fails_closed() {
        let references = published().unwrap();
        let mut td = td_for(&references[0]);
        td.mr_td[0] ^= 1;
        let error = match_td(references, &td).unwrap_err();
        assert!(
            error.to_string().contains("not in the published"),
            "{error:#}"
        );
    }

    #[test]
    fn any_runtime_rtmr_mismatch_fails_closed() {
        let references = published().unwrap();
        for register in 0..4 {
            let mut td = td_for(&references[0]);
            match register {
                0 => td.rt_mr0[47] ^= 1,
                1 => td.rt_mr1[47] ^= 1,
                2 => td.rt_mr2[47] ^= 1,
                _ => td.rt_mr3[47] ^= 1,
            }
            let error = match_td(references, &td).unwrap_err();
            assert!(
                error.to_string().contains("RTMR"),
                "RTMR{register}: {error:#}"
            );
        }
    }

    #[test]
    fn a_boot_time_quote_is_not_a_runtime_match() {
        let references = published().unwrap();
        let mut td = td_for(&references[0]);
        td.rt_mr3 = [0; 48];
        assert!(match_td(references, &td).is_err());
    }

    #[test]
    fn gpu_models_map_to_one_nras_architecture() {
        let names = |list: &[&str]| {
            list.iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(gpu_arch(&names(&["h200"])), Some("HOPPER"));
        assert_eq!(gpu_arch(&names(&["b300"])), Some("BLACKWELL"));
        assert_eq!(gpu_arch(&names(&["h200", "b200"])), None);
        assert_eq!(gpu_arch(&names(&["mi300"])), None);
        assert_eq!(gpu_arch(&[]), None);
    }
}
