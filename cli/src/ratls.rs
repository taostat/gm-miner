//! RA-TLS certificate verification for gmcli worker connections.
//!
//! The verifier extracts dstack's combined or split attestation extensions,
//! validates the quote and its TLS public-key binding, then checks the
//! measured worker identity and image against the run's registry snapshot.

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use dstack_attest::{
    attestation::{Attestation, VersionedAttestation},
    ccel::RuntimeEvent,
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, ServerName, UnixTime},
    CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use x509_parser::{
    certificate::X509Certificate, der_parser::asn1_rs::OctetString, oid_registry::Oid,
    prelude::FromDer as _,
};

/// PCCS endpoint used to fetch Intel DCAP collateral.
pub const DEFAULT_PCCS_URL: &str = "https://pccs.phala.network";

const QUOTE_VERIFICATION_TIMEOUT: Duration = Duration::from_secs(20);
// The request deadline must outlast a stalled collateral fetch.
const _: () = assert!(
    QUOTE_VERIFICATION_TIMEOUT.as_secs() < crate::client::DATA_PLANE_PROBE_TIMEOUT.as_secs(),
    "quote verification timeout must be shorter than the data-plane probe timeout"
);
const OS_REFERENCES_JSON: &str = include_str!("os_references.json");

static OS_REFERENCES: LazyLock<Result<OsReferenceTable, String>> =
    LazyLock::new(|| parse_os_reference_table(OS_REFERENCES_JSON));

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OsReferenceTable {
    schema_version: u32,
    references: Vec<OsMeasurementReference>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OsMeasurementReference {
    source: String,
    source_sha256: String,
    os_image_hash: String,
    image: String,
    cpu_count: u32,
    memory_size: u64,
    mrtd: String,
    rtmr0: String,
    rtmr1: String,
    rtmr2: String,
}

/// A registry-approved measured image version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedImage {
    /// Lowercase hexadecimal measured Compose hash.
    pub compose_hash: String,
    /// Lowercase hexadecimal measured OS image hash.
    pub os_image_hash: String,
}

/// Claims a worker connection must prove before gmcli sends its node key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerExpectation {
    /// Tracked Phala app id, with an optional `app_` prefix.
    pub app_id: String,
    /// Approved Compose and OS image hash pairs from one registry snapshot.
    pub approved: Vec<ApprovedImage>,
}

/// Worker identity and measurements extracted from a verified quote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedWorker {
    /// Lowercase hexadecimal dstack app id.
    pub app_id: String,
    /// Lowercase hexadecimal measured Compose hash.
    pub compose_hash: String,
    /// Lowercase hexadecimal measured OS image hash.
    pub os_image_hash: String,
    /// Lowercase hexadecimal quoted TD measurement.
    pub mrtd: String,
    /// Lowercase hexadecimal quoted RTMR0.
    pub rtmr0: String,
    /// Lowercase hexadecimal quoted RTMR1.
    pub rtmr1: String,
    /// Lowercase hexadecimal quoted RTMR2.
    pub rtmr2: String,
    /// TDX quote TCB status.
    pub tcb_status: String,
    /// Whether the TDX debug attribute is set.
    pub debug: bool,
}

/// Verifies a dstack quote against the presented certificate public key.
pub trait QuoteVerifier: Send + Sync + std::fmt::Debug {
    /// Verify an attestation and return its measured worker claims.
    ///
    /// # Errors
    /// Returns an error when quote verification or claim extraction fails.
    fn verify(
        &self,
        attestation: VersionedAttestation,
        spki_der: &[u8],
    ) -> Result<AttestedWorker, String>;
}

/// Production quote verifier backed by dstack's DCAP and RTMR3 checks.
#[derive(Debug, Clone)]
pub struct DstackQuoteVerifier {
    /// PCCS URL from which dstack fetches DCAP collateral.
    pub pccs_url: String,
}

impl Default for DstackQuoteVerifier {
    fn default() -> Self {
        Self {
            pccs_url: DEFAULT_PCCS_URL.to_owned(),
        }
    }
}

impl QuoteVerifier for DstackQuoteVerifier {
    fn verify(
        &self,
        attestation: VersionedAttestation,
        spki_der: &[u8],
    ) -> Result<AttestedWorker, String> {
        verify_dstack_attestation(attestation, spki_der, &self.pccs_url)
    }
}

/// Require a verified worker to match the tracked identity and an approved
/// Compose and OS image pair.
///
/// # Errors
/// Returns a field-specific explanation ending with the node-key guarantee
/// when any claim does not match.
pub fn check_expectation(
    claims: &AttestedWorker,
    expected: &WorkerExpectation,
) -> Result<(), String> {
    if claims.tcb_status != "UpToDate" {
        return Err(expectation_error(
            "tcb_status",
            &format!("{:?}", claims.tcb_status),
            "\"UpToDate\"",
        ));
    }
    if claims.debug {
        return Err(expectation_error(
            "debug",
            &claims.debug.to_string(),
            "false",
        ));
    }

    let observed_app_id = normalize_app_id(&claims.app_id);
    let expected_app_id = normalize_app_id(&expected.app_id);
    if expected_app_id.is_empty() || observed_app_id != expected_app_id {
        return Err(expectation_error(
            "app_id",
            &format!("{observed_app_id:?}"),
            &if expected_app_id.is_empty() {
                format!("{expected_app_id:?} (empty expected app id never matches)")
            } else {
                format!("{expected_app_id:?}")
            },
        ));
    }

    let observed_compose = crate::deploy::normalize_hash(&claims.compose_hash);
    let observed_os_image = crate::deploy::normalize_hash(&claims.os_image_hash);
    let approved: Vec<(String, String)> = expected
        .approved
        .iter()
        .map(|image| {
            (
                crate::deploy::normalize_hash(&image.compose_hash),
                crate::deploy::normalize_hash(&image.os_image_hash),
            )
        })
        .collect();
    if approved
        .iter()
        .any(|(compose, os)| compose == &observed_compose && os == &observed_os_image)
    {
        return check_os_measurements(claims);
    }

    let approved_pairs = format_approved_pairs(&approved);
    if approved.is_empty() {
        return Err(expectation_error(
            "compose_hash/os_image_hash",
            &format!("compose_hash={observed_compose:?}, os_image_hash={observed_os_image:?}"),
            "a matching pair from an approved registry image version",
        ));
    }
    if !approved
        .iter()
        .any(|(compose, _)| compose == &observed_compose)
    {
        return Err(expectation_error(
            "compose_hash",
            &format!("{observed_compose:?}"),
            &approved_pairs,
        ));
    }
    if !approved
        .iter()
        .any(|(_, os_image)| os_image == &observed_os_image)
    {
        return Err(expectation_error(
            "os_image_hash",
            &format!("{observed_os_image:?}"),
            &approved_pairs,
        ));
    }
    Err(expectation_error(
        "compose_hash/os_image_hash",
        &format!("compose_hash={observed_compose:?}, os_image_hash={observed_os_image:?}"),
        &format!("both fields from one approved image version: {approved_pairs}"),
    ))
}

fn check_os_measurements(claims: &AttestedWorker) -> Result<(), String> {
    let references = match &*OS_REFERENCES {
        Ok(references) => references,
        Err(error) => {
            return Err(format!(
                "os_measurements reference table error for os_image_hash {:?}: {error}; no node key was sent on this connection",
                claims.os_image_hash
            ));
        }
    };
    let matching_reference = references.references.iter().any(|reference| {
        reference.os_image_hash == claims.os_image_hash
            && reference.mrtd == claims.mrtd
            && reference.rtmr0 == claims.rtmr0
            && reference.rtmr1 == claims.rtmr1
            && reference.rtmr2 == claims.rtmr2
    });
    if !matching_reference {
        return Err(format!(
            "os_measurements mismatch for os_image_hash {:?}: no reference matches the quoted MRTD/RTMR0-2 for that OS image (unsupported VM size or OS build); no node key was sent on this connection",
            claims.os_image_hash
        ));
    }
    Ok(())
}

fn parse_os_reference_table(json: &str) -> Result<OsReferenceTable, String> {
    let table: OsReferenceTable = serde_json::from_str(json)
        .map_err(|error| format!("parse cli/src/os_references.json: {error}"))?;
    if table.schema_version != 1 {
        return Err(format!(
            "cli/src/os_references.json has unsupported schema_version {}; expected 1",
            table.schema_version
        ));
    }
    if table.references.is_empty() {
        return Err("cli/src/os_references.json has no OS measurement references".to_owned());
    }

    for (index, reference) in table.references.iter().enumerate() {
        let row = index + 1;
        if reference.source.is_empty() || reference.image.is_empty() {
            return Err(format!(
                "cli/src/os_references.json reference row {row} has an empty source or image"
            ));
        }
        if !is_lowercase_hex(&reference.source_sha256, 64) {
            return Err(format!(
                "cli/src/os_references.json reference row {row} source_sha256 must be 64 lowercase hexadecimal characters"
            ));
        }
        if reference.cpu_count == 0 || reference.memory_size == 0 {
            return Err(format!(
                "cli/src/os_references.json reference row {row} must have a nonzero VM size"
            ));
        }
        if !is_lowercase_hex(&reference.os_image_hash, 64) {
            return Err(format!(
                "cli/src/os_references.json reference row {row} os_image_hash must be 64 lowercase hexadecimal characters"
            ));
        }
        for (name, value) in [
            ("mrtd", &reference.mrtd),
            ("rtmr0", &reference.rtmr0),
            ("rtmr1", &reference.rtmr1),
            ("rtmr2", &reference.rtmr2),
        ] {
            if !is_lowercase_hex(value, 96) {
                return Err(format!(
                    "cli/src/os_references.json reference row {row} {name} must be 96 lowercase hexadecimal characters"
                ));
            }
        }
    }
    Ok(table)
}

fn is_lowercase_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn expectation_error(field: &str, observed: &str, expected: &str) -> String {
    format!(
        "{field} mismatch: observed {observed}, expected {expected}; no node key was sent on this connection"
    )
}

fn format_approved_pairs(approved: &[(String, String)]) -> String {
    let pairs = approved
        .iter()
        .map(|(compose, os_image)| format!("(compose_hash={compose}, os_image_hash={os_image})"))
        .collect::<Vec<_>>();
    format!("[{}]", pairs.join(", "))
}

fn normalize_app_id(app_id: &str) -> String {
    let unprefixed = if app_id
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("app_"))
    {
        &app_id[4..]
    } else {
        app_id
    };
    crate::deploy::normalize_hash(unprefixed)
}

/// Rustls certificate verifier that checks dstack claims for every connection.
pub struct WorkerCertVerifier {
    expected: WorkerExpectation,
    quote_verifier: Arc<dyn QuoteVerifier>,
    verified: Mutex<HashMap<[u8; 32], AttestedWorker>>,
    sig_algs: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for WorkerCertVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkerCertVerifier")
            .field("expected", &self.expected)
            .field("quote_verifier", &self.quote_verifier)
            .field(
                "verified_certificates",
                &self.verified.lock().map(|cache| cache.len()),
            )
            .finish_non_exhaustive()
    }
}

impl WorkerCertVerifier {
    /// Build a verifier using dstack's quote verification and the default PCCS.
    #[must_use]
    pub fn new(expected: WorkerExpectation) -> Self {
        Self::with_quote_verifier(expected, Arc::new(DstackQuoteVerifier::default()))
    }

    /// Build a verifier with a custom quote verifier for tests or embedding.
    #[must_use]
    pub fn with_quote_verifier(
        expected: WorkerExpectation,
        quote_verifier: Arc<dyn QuoteVerifier>,
    ) -> Self {
        Self {
            expected,
            quote_verifier,
            verified: Mutex::new(HashMap::new()),
            sig_algs: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }

    fn verify_attestation(&self, end_entity: &CertificateDer<'_>) -> Result<(), TlsError> {
        let key: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        let claims = {
            let mut verified = self
                .verified
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(claims) = verified.get(&key) {
                claims.clone()
            } else {
                let (_, cert) =
                    X509Certificate::from_der(end_entity.as_ref()).map_err(|error| {
                        ratls_error(format!("decode worker certificate: {error:?}"))
                    })?;
                let attestation = extract_attestation(&cert)?;
                let claims = self
                    .quote_verifier
                    .verify(attestation, cert.public_key().raw)
                    .map_err(ratls_error)?;
                verified.insert(key, claims.clone());
                claims
            }
        };
        check_expectation(&claims, &self.expected).map_err(ratls_error)
    }
}

impl ServerCertVerifier for WorkerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.verify_attestation(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.sig_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.sig_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.sig_algs.supported_schemes()
    }
}

fn extract_attestation(cert: &X509Certificate<'_>) -> Result<VersionedAttestation, TlsError> {
    if let Some(bytes) = ext_octet_string(cert, PHALA_RATLS_ATTESTATION_OID)? {
        return VersionedAttestation::from_bytes(&bytes)
            .map_err(|error| ratls_error(format!("decode dstack attestation: {error:#}")));
    }

    let Some(quote) = ext_octet_string(cert, PHALA_RATLS_TDX_QUOTE_OID)? else {
        return Err(ratls_error(
            "worker certificate has no dstack RA-TLS attestation extension".to_owned(),
        ));
    };
    let event_log = ext_octet_string(cert, PHALA_RATLS_EVENT_LOG_OID)?.ok_or_else(|| {
        ratls_error("split-form TDX quote has no paired event log extension".to_owned())
    })?;
    Ok(Attestation::from_tdx_quote(quote, &event_log)
        .map_err(|error| ratls_error(format!("decode split-form dstack attestation: {error:#}")))?
        .into_versioned())
}

fn ext_octet_string(cert: &X509Certificate<'_>, oid: &[u64]) -> Result<Option<Vec<u8>>, TlsError> {
    let oid = Oid::from(oid).map_err(|_| ratls_error("invalid internal RA-TLS OID".to_owned()))?;
    let Some(extension) = cert
        .extensions()
        .iter()
        .find(|extension| extension.oid == oid)
    else {
        return Ok(None);
    };
    unwrap_der_octet_string(extension.value).map(Some)
}

fn unwrap_der_octet_string(der: &[u8]) -> Result<Vec<u8>, TlsError> {
    let malformed = || ratls_error("RA-TLS extension value is not a DER OCTET STRING".to_owned());
    let (rest, octet_string) = OctetString::from_der(der).map_err(|_| malformed())?;
    if !rest.is_empty() {
        return Err(malformed());
    }
    Ok(octet_string.into_cow().into_owned())
}

fn verify_dstack_attestation(
    attestation: VersionedAttestation,
    spki_der: &[u8],
    pccs_url: &str,
) -> Result<AttestedWorker, String> {
    let spki_der = spki_der.to_vec();
    let pccs_url = pccs_url.to_owned();
    let handle = std::thread::Builder::new()
        .name("gmcli-ra-tls-verify".to_owned())
        .spawn(move || verify_dstack_attestation_blocking(attestation, &spki_der, &pccs_url))
        .map_err(|error| format!("spawn RA-TLS verification thread: {error}"))?;
    let join = || {
        handle
            .join()
            .map_err(|_| "RA-TLS verification thread panicked".to_owned())?
    };
    if tokio::runtime::Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
    {
        tokio::task::block_in_place(join)
    } else {
        join()
    }
}

fn verify_dstack_attestation_blocking(
    attestation: VersionedAttestation,
    spki_der: &[u8],
    pccs_url: &str,
) -> Result<AttestedWorker, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("build RA-TLS verification runtime: {error}"))?;
    let verified = runtime.block_on(async {
        match tokio::time::timeout(
            QUOTE_VERIFICATION_TIMEOUT,
            attestation
                .into_v1()
                .verify_with_ra_pubkey(spki_der, Some(pccs_url)),
        )
        .await
        {
            Ok(Ok(verified)) => Ok(verified),
            Ok(Err(error)) => Err(format!(
                "dstack RA-TLS attestation verification: {error:#}"
            )),
            Err(_) => Err(format!(
                "dstack RA-TLS quote verification using PCCS URL {pccs_url} timed out after {} seconds",
                QUOTE_VERIFICATION_TIMEOUT.as_secs()
            )),
        }
    })?;

    let tdx_report = verified
        .report
        .tdx_report()
        .ok_or_else(|| "worker attestation has no TDX report".to_owned())?;
    let td_report = tdx_report
        .report
        .as_td10()
        .ok_or_else(|| "worker attestation has no TD10 or TD15 report".to_owned())?;
    let app_info = verified
        .decode_app_info(false)
        .map_err(|error| format!("decode app info from worker event log: {error:#}"))?;
    let app_id = nonempty_hex(&app_info.app_id, "app-id")?;
    if find_runtime_event(&verified.runtime_events, "compose-hash").is_none() {
        return Err("worker RTMR3 event log has no compose-hash event".to_owned());
    }
    let compose_hash = nonempty_hex(&app_info.compose_hash, "compose-hash")?;
    let os_image_hash = find_runtime_event(&verified.runtime_events, "os-image-hash")
        .map(|event| hex::encode(&event.payload))
        .ok_or_else(|| "worker RTMR3 event log has no os-image-hash event".to_owned())?;
    if os_image_hash.is_empty() {
        return Err("worker RTMR3 os-image-hash event is empty".to_owned());
    }

    Ok(AttestedWorker {
        app_id,
        compose_hash,
        os_image_hash,
        mrtd: hex::encode(td_report.mr_td),
        rtmr0: hex::encode(td_report.rt_mr0),
        rtmr1: hex::encode(td_report.rt_mr1),
        rtmr2: hex::encode(td_report.rt_mr2),
        tcb_status: tdx_report.status.clone(),
        debug: td_report.td_attributes[0] & 1 != 0,
    })
}

fn nonempty_hex(value: &[u8], event: &str) -> Result<String, String> {
    if value.is_empty() {
        return Err(format!("worker event log has no {event} event"));
    }
    Ok(hex::encode(value))
}

fn find_runtime_event<'a>(events: &'a [RuntimeEvent], name: &str) -> Option<&'a RuntimeEvent> {
    events
        .iter()
        .take_while(|event| event.event != "system-ready")
        .find(|event| event.event == name)
}

fn ratls_error(message: String) -> TlsError {
    TlsError::InvalidCertificate(CertificateError::Other(rustls::OtherError(Arc::new(
        RatlsError(message),
    ))))
}

#[derive(Debug)]
struct RatlsError(String);

impl std::fmt::Display for RatlsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "RA-TLS verification failed: {}", self.0)
    }
}

impl std::error::Error for RatlsError {}

const PHALA_RATLS_ATTESTATION_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 62397, 1, 8];
const PHALA_RATLS_TDX_QUOTE_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 62397, 1, 1];
const PHALA_RATLS_EVENT_LOG_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 62397, 1, 2];

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use dstack_attest::attestation::TdxAttestationExt as _;

    const APP_ID: &str = "e1125346854e02364fbc123c593076a53a76bb10";
    const COMPOSE_HASH: &str = "0d75dcd1311506ec717f9bac9628e4edfed8023115ea7e78aa0a1086a8b67a79";
    const SPLIT_APP_ID: &str = "1010f1d4f98ff84fca7652bbe1a8d0332538a61e";
    const SPLIT_COMPOSE_HASH: &str =
        "11a1d917e60df8998d44d5b114b5f8f8d9f2f306908505f66091cc4af623a5c9";
    const SPLIT_OS_IMAGE_HASH: &str =
        "761c05d282c81abeae2d1a8f6d5b1e039c8ce14cc95a6da020b9ed2ff1056816";
    const DSTACK_065_OS_IMAGE_HASH: &str =
        "4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623";
    const DSTACK_065_CERT: &[u8] = include_bytes!("../tests/fixtures/ratls_dstack_0_6_5_cert.der");
    const SPLIT_CERT: &[u8] = include_bytes!("../tests/fixtures/ratls_split_form_cert.der");
    type ClaimMutation = (&'static str, fn(&mut AttestedWorker));

    fn decode_fixture_claims(cert_der: &[u8]) -> (String, String, String) {
        let (_, cert) = X509Certificate::from_der(cert_der).expect("parse fixture certificate");
        let attestation = extract_attestation(&cert).expect("extract fixture attestation");
        let attestation = attestation.into_v1();
        let app_info = attestation
            .decode_app_info(false)
            .expect("decode app info from fixture");
        let os_image_hash = find_runtime_event(attestation.stack.runtime_events(), "os-image-hash")
            .map(|event| hex::encode(&event.payload))
            .expect("find measured os-image-hash event");
        (
            hex::encode(app_info.app_id),
            hex::encode(app_info.compose_hash),
            os_image_hash,
        )
    }

    fn reference_by_source(source: &str) -> &'static OsMeasurementReference {
        OS_REFERENCES
            .as_ref()
            .expect("parse OS measurement reference table")
            .references
            .iter()
            .find(|reference| reference.source == source)
            .expect("find expected OS measurement reference")
    }

    fn dstack_065_small_reference() -> &'static OsMeasurementReference {
        reference_by_source("miner-dstack-0.6.5-4771a29e-tdx-small.json")
    }

    fn dstack_065_fixture_reference() -> &'static OsMeasurementReference {
        reference_by_source("miner-dstack-0.6.5-4771a29e.json")
    }

    #[test]
    fn os_reference_table_parses_and_has_valid_rows_for_each_os_image_hash() {
        let table = parse_os_reference_table(OS_REFERENCES_JSON)
            .expect("parse and validate cli/src/os_references.json");
        assert_eq!(table.schema_version, 1);
        assert!(!table.references.is_empty());
        for reference in &table.references {
            assert!(is_lowercase_hex(&reference.os_image_hash, 64));
            assert!(is_lowercase_hex(&reference.mrtd, 96));
            assert!(is_lowercase_hex(&reference.rtmr0, 96));
            assert!(is_lowercase_hex(&reference.rtmr1, 96));
            assert!(is_lowercase_hex(&reference.rtmr2, 96));
        }
    }

    #[test]
    fn dstack_065_fixture_quote_registers_match_its_os_reference_offline() {
        let (_, cert) = X509Certificate::from_der(DSTACK_065_CERT).expect("parse fixture cert");
        let attestation = extract_attestation(&cert).expect("extract fixture attestation");
        let quote_bytes = attestation
            .into_v1()
            .tdx_quote_bytes()
            .expect("fixture attestation contains TDX quote bytes");
        let quote = dcap_qvl::quote::Quote::parse(&quote_bytes).expect("parse fixture TDX quote");
        let td_report = quote
            .report
            .as_td10()
            .expect("fixture quote has TD10 report");
        let reference = dstack_065_fixture_reference();

        assert_eq!(reference.os_image_hash, DSTACK_065_OS_IMAGE_HASH);
        assert_eq!(hex::encode(td_report.mr_td), reference.mrtd);
        assert_eq!(hex::encode(td_report.rt_mr0), reference.rtmr0);
        assert_eq!(hex::encode(td_report.rt_mr1), reference.rtmr1);
        assert_eq!(hex::encode(td_report.rt_mr2), reference.rtmr2);
    }

    #[test]
    fn extracts_split_form_app_compose_and_measured_os_image_hash() {
        assert_eq!(
            decode_fixture_claims(SPLIT_CERT),
            (
                SPLIT_APP_ID.to_owned(),
                SPLIT_COMPOSE_HASH.to_owned(),
                SPLIT_OS_IMAGE_HASH.to_owned(),
            )
        );
    }

    #[test]
    fn extracts_dstack_065_app_compose_and_measured_os_image_hash() {
        let (app_id, compose_hash, os_image_hash) = decode_fixture_claims(DSTACK_065_CERT);
        assert_eq!(app_id, APP_ID);
        assert_eq!(compose_hash, COMPOSE_HASH);
        assert_eq!(os_image_hash, DSTACK_065_OS_IMAGE_HASH);
    }

    #[test]
    fn dstack_verifier_rejects_wrong_key_before_pccs_access() {
        let (_, cert) = X509Certificate::from_der(DSTACK_065_CERT).expect("parse fixture cert");
        let attestation = extract_attestation(&cert).expect("extract fixture quote");
        let verifier = DstackQuoteVerifier {
            pccs_url: "https://pccs.invalid".to_owned(),
        };
        let binding_error = verifier
            .verify(attestation.clone(), b"different SPKI")
            .expect_err("different key must fail report-data binding");
        assert!(
            binding_error.contains("report data mismatch"),
            "{binding_error}"
        );
    }

    /// This is the only test exercising the full production quote-verification
    /// path; run it manually when Intel collateral access is available.
    #[test]
    #[ignore = "fetches Intel collateral from the live PCCS"]
    fn production_dstack_verifier_accepts_dstack_065_fixture_with_live_collateral() {
        let verifier = WorkerCertVerifier::new(WorkerExpectation {
            app_id: APP_ID.to_owned(),
            approved: vec![ApprovedImage {
                compose_hash: COMPOSE_HASH.to_owned(),
                os_image_hash: DSTACK_065_OS_IMAGE_HASH.to_owned(),
            }],
        });
        let cert = CertificateDer::from(DSTACK_065_CERT);
        verifier
            .verify_server_cert(
                &cert,
                &[],
                &ServerName::try_from("worker.test").expect("valid server name"),
                &[],
                UnixTime::now(),
            )
            .expect("production verifier accepts fixture quote and approved worker claims");
    }

    #[derive(Debug)]
    struct CountingVerifier {
        calls: AtomicUsize,
        claims: AttestedWorker,
    }

    impl QuoteVerifier for CountingVerifier {
        fn verify(
            &self,
            _attestation: VersionedAttestation,
            _spki_der: &[u8],
        ) -> Result<AttestedWorker, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.claims.clone())
        }
    }

    fn claims() -> AttestedWorker {
        let reference = dstack_065_small_reference();
        AttestedWorker {
            app_id: APP_ID.to_owned(),
            compose_hash: COMPOSE_HASH.to_owned(),
            os_image_hash: DSTACK_065_OS_IMAGE_HASH.to_owned(),
            mrtd: reference.mrtd.clone(),
            rtmr0: reference.rtmr0.clone(),
            rtmr1: reference.rtmr1.clone(),
            rtmr2: reference.rtmr2.clone(),
            tcb_status: "UpToDate".to_owned(),
            debug: false,
        }
    }

    fn expectation() -> WorkerExpectation {
        WorkerExpectation {
            app_id: format!("app_{APP_ID}"),
            approved: vec![ApprovedImage {
                compose_hash: COMPOSE_HASH.to_owned(),
                os_image_hash: DSTACK_065_OS_IMAGE_HASH.to_owned(),
            }],
        }
    }

    fn fixture_verifier(
        expected: WorkerExpectation,
        quote_verifier: Arc<dyn QuoteVerifier>,
    ) -> WorkerCertVerifier {
        WorkerCertVerifier::with_quote_verifier(expected, quote_verifier)
    }

    fn verify_cert(verifier: &WorkerCertVerifier, cert_der: &[u8]) -> Result<(), TlsError> {
        verifier
            .verify_server_cert(
                &CertificateDer::from(cert_der.to_vec()),
                &[],
                &ServerName::try_from("worker.test").expect("valid server name"),
                &[],
                UnixTime::now(),
            )
            .map(|_| ())
    }

    fn self_signed_cert_without_attestation() -> Vec<u8> {
        let params = rcgen::CertificateParams::new(vec!["worker.test".to_owned()])
            .expect("build certificate params");
        let key = rcgen::KeyPair::generate().expect("generate certificate key");
        params
            .self_signed(&key)
            .expect("self-sign certificate")
            .der()
            .to_vec()
    }

    #[test]
    fn rejects_a_plain_self_signed_certificate_without_calling_quote_verifier() {
        let quote_verifier = Arc::new(CountingVerifier {
            calls: AtomicUsize::new(0),
            claims: claims(),
        });
        let verifier = fixture_verifier(expectation(), quote_verifier.clone());
        let error = verify_cert(&verifier, &self_signed_cert_without_attestation())
            .expect_err("certificate without RA-TLS extension must be rejected");
        assert!(format!("{error:?}").contains("attestation extension"));
        assert_eq!(quote_verifier.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn checks_every_expected_worker_claim() {
        check_expectation(&claims(), &expectation()).expect("matching claims pass");

        let failures: [ClaimMutation; 5] = [
            ("tcb_status", |claim: &mut AttestedWorker| {
                claim.tcb_status = "OutOfDate".to_owned();
            }),
            ("debug", |claim: &mut AttestedWorker| {
                claim.debug = true;
            }),
            ("app_id", |claim: &mut AttestedWorker| {
                claim.app_id = "wrong".to_owned();
            }),
            ("compose_hash", |claim: &mut AttestedWorker| {
                claim.compose_hash = "wrong".to_owned();
            }),
            ("os_image_hash", |claim: &mut AttestedWorker| {
                claim.os_image_hash = "wrong".to_owned();
            }),
        ];
        for (field, change) in failures {
            let mut observed = claims();
            change(&mut observed);
            let message =
                check_expectation(&observed, &expectation()).expect_err("changed claim must fail");
            assert!(message.starts_with(field), "{message}");
            assert!(message.ends_with("; no node key was sent on this connection"));
        }

        let empty_app_id = WorkerExpectation {
            app_id: String::new(),
            ..expectation()
        };
        let message = check_expectation(&claims(), &empty_app_id)
            .expect_err("empty tracked app id must fail");
        assert!(message.starts_with("app_id"), "{message}");

        let split_approval = WorkerExpectation {
            app_id: APP_ID.to_owned(),
            approved: vec![
                ApprovedImage {
                    compose_hash: COMPOSE_HASH.to_owned(),
                    os_image_hash: "other-os".to_owned(),
                },
                ApprovedImage {
                    compose_hash: "other-compose".to_owned(),
                    os_image_hash: DSTACK_065_OS_IMAGE_HASH.to_owned(),
                },
            ],
        };
        let message = check_expectation(&claims(), &split_approval)
            .expect_err("hashes from different approved rows must not combine");
        assert!(
            message.starts_with("compose_hash/os_image_hash"),
            "{message}"
        );
        assert!(message.contains("compose_hash="), "{message}");
        assert!(message.contains("os_image_hash="), "{message}");
    }

    fn assert_os_measurements_rejected(claims: &AttestedWorker, expected: &WorkerExpectation) {
        let message = check_expectation(claims, expected)
            .expect_err("unreferenced OS measurements must be rejected");
        assert!(message.starts_with("os_measurements"), "{message}");
        assert!(message.contains(&claims.os_image_hash), "{message}");
        assert!(
            message.contains("no reference matches the quoted MRTD/RTMR0-2"),
            "{message}"
        );
        assert!(message.ends_with("; no node key was sent on this connection"));
    }

    #[test]
    fn check_expectation_requires_all_quoted_os_boot_registers_to_match() {
        check_expectation(&claims(), &expectation()).expect("matching OS registers pass");

        let mutations: [ClaimMutation; 4] = [
            ("MRTD", |claim: &mut AttestedWorker| {
                claim.mrtd = "0".repeat(96);
            }),
            ("RTMR0", |claim: &mut AttestedWorker| {
                claim.rtmr0 = "0".repeat(96);
            }),
            ("RTMR1", |claim: &mut AttestedWorker| {
                claim.rtmr1 = "0".repeat(96);
            }),
            ("RTMR2", |claim: &mut AttestedWorker| {
                claim.rtmr2 = "0".repeat(96);
            }),
        ];
        for (_, mutate) in mutations {
            let mut observed = claims();
            mutate(&mut observed);
            assert_os_measurements_rejected(&observed, &expectation());
        }

        let other_os_reference = reference_by_source("miner-dstack-0.5.15-4597735f-tdx-small.json");
        let mut observed = claims();
        observed.mrtd.clone_from(&other_os_reference.mrtd);
        observed.rtmr0.clone_from(&other_os_reference.rtmr0);
        observed.rtmr1.clone_from(&other_os_reference.rtmr1);
        observed.rtmr2.clone_from(&other_os_reference.rtmr2);
        assert_os_measurements_rejected(&observed, &expectation());

        let mut no_reference_claims = claims();
        no_reference_claims.os_image_hash = "0".repeat(64);
        let no_reference_expectation = WorkerExpectation {
            approved: vec![ApprovedImage {
                compose_hash: COMPOSE_HASH.to_owned(),
                os_image_hash: no_reference_claims.os_image_hash.clone(),
            }],
            ..expectation()
        };
        assert_os_measurements_rejected(&no_reference_claims, &no_reference_expectation);
    }

    #[test]
    fn caches_only_quote_verification_and_checks_claims_on_each_call() {
        let quote_verifier = Arc::new(CountingVerifier {
            calls: AtomicUsize::new(0),
            claims: claims(),
        });
        let verifier = fixture_verifier(expectation(), quote_verifier.clone());
        verify_cert(&verifier, DSTACK_065_CERT).expect("first certificate verification passes");
        verify_cert(&verifier, DSTACK_065_CERT).expect("cached certificate passes again");
        assert_eq!(quote_verifier.calls.load(Ordering::SeqCst), 1);

        let wrong_expectation = WorkerExpectation {
            app_id: "wrong-app".to_owned(),
            ..expectation()
        };
        let wrong_verifier = fixture_verifier(wrong_expectation, quote_verifier.clone());
        for _ in 0..2 {
            let error = verify_cert(&wrong_verifier, DSTACK_065_CERT)
                .expect_err("the quote claims do not satisfy a different expectation");
            assert!(format!("{error:?}").contains("app_id"));
        }
        assert_eq!(quote_verifier.calls.load(Ordering::SeqCst), 2);
    }
}
