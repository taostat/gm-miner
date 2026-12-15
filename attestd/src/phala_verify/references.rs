//! TDX measurement references for Phala's gateway and model CVMs, compiled in.
//!
//! dstack measures firmware, kernel and command line into MRTD and RTMR0-2;
//! RTMR0 also reflects the VM's CPU, memory and GPU configuration, so each
//! hardware class has its own entry. gm authored the file from the quotes
//! captured on 2026-12-15 (`tests/fixtures/phala/`), and its SHA-256 is
//! pinned by a test. A new OS image or hardware class is admitted only
//! after gm commits a newer file.

use std::sync::OnceLock;

use dcap_qvl::quote::TDReport10;
use serde::Deserialize;

use crate::phala_verify::error::PhalaError;

const COMPILED: &[u8] = include_bytes!("../../references/phala/measurements-2026-12-15.json");

/// One measured dstack OS image on one hardware class.
#[derive(Clone, Debug)]
pub struct Reference {
    pub name: String,
    /// The GPUs this hardware class passes through.
    pub gpu_count: usize,
    mrtd: [u8; 48],
    rtmrs: [[u8; 48]; 3],
}

#[derive(Deserialize)]
struct Entry {
    name: String,
    gpu_count: usize,
    mrtd: String,
    rtmr0: String,
    rtmr1: String,
    rtmr2: String,
}

/// The compiled references, parsed once.
///
/// # Errors
///
/// Returns [`PhalaError::Reference`] when the compiled file does not parse.
pub fn compiled() -> Result<&'static [Reference], PhalaError> {
    static PARSED: OnceLock<Result<Vec<Reference>, String>> = OnceLock::new();
    PARSED
        .get_or_init(|| parse(COMPILED))
        .as_deref()
        .map_err(|error| PhalaError::Reference(format!("Phala measurements: {error}")))
}

fn parse(body: &[u8]) -> Result<Vec<Reference>, String> {
    let entries: Vec<Entry> = serde_json::from_slice(body).map_err(|error| error.to_string())?;
    entries
        .into_iter()
        .map(|entry| {
            let Entry {
                name,
                gpu_count,
                mrtd,
                rtmr0,
                rtmr1,
                rtmr2,
            } = entry;
            Ok(Reference {
                mrtd: register(&mrtd)?,
                rtmrs: [register(&rtmr0)?, register(&rtmr1)?, register(&rtmr2)?],
                name,
                gpu_count,
            })
        })
        .collect()
}

fn register(value: &str) -> Result<[u8; 48], String> {
    hex::decode(value)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| format!("register {value} is not 48 hex bytes"))
}

/// The reference whose MRTD and RTMR0-2 all equal the quote's.
///
/// # Errors
///
/// Returns [`PhalaError::Measurement`] when none does, naming the MRTD.
pub fn match_td(td: &TDReport10) -> Result<&'static Reference, PhalaError> {
    let rtmrs = [td.rt_mr0, td.rt_mr1, td.rt_mr2];
    compiled()?
        .iter()
        .find(|reference| reference.mrtd == td.mr_td && reference.rtmrs == rtmrs)
        .ok_or_else(|| PhalaError::Measurement(format!("MRTD {}", hex::encode(td.mr_td))))
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test values fail the test")]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};

    const COMPILED_SHA256: &str =
        "aa2300c951357ddd465bde63f9ced984e4b6cf964f0185680c73df208ac512fa";

    #[test]
    fn compiled_file_is_pinned() {
        assert_eq!(hex::encode(Sha256::digest(COMPILED)), COMPILED_SHA256);
        let counts = compiled()
            .unwrap()
            .iter()
            .map(|reference| reference.gpu_count)
            .collect::<Vec<_>>();
        assert_eq!(counts, [0, 4, 2, 1]);
    }
}
