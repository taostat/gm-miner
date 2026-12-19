#![expect(
    clippy::unwrap_used,
    reason = "test fixtures intentionally fail hard on malformed local values"
)]
//! The successful end-to-end path uses the recorded SNP v2 capture, signed
//! release document and AMD CRL. A recorded TDX response exercises the
//! fail-closed admission gate. Direct evidence tests retain the TDX appraisal
//! fixtures for the verification code used by other paths.

use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use dcap_qvl::policy::QuoteClaims;
use dcap_qvl::quote::{EnclaveReport, Report, TDReport10};
use dcap_qvl::tcb_info::TcbStatus;
use futures_util::stream;
use http_body_util::{Either, Full};
use hyper::service::service_fn;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::binding;
use super::evidence::{
    verify_attestation, Binding, BindingGuard, KeyPossession, Measurements, TdxFixture,
};
use super::*;

const FIXTURE_NOW: u64 = 1_793_789_636;
/// Within the test leaf's validity, which ends in 2126.
const TEST_KEYSET_NOT_AFTER: &str = "2126-01-01T00:00:00Z";
const ATTESTATION: &[u8] = include_bytes!("../../tests/fixtures/kubetee/attestation.json");
const SESSION_LEAF: &[u8] = include_bytes!("../../tests/fixtures/kubetee/session_leaf.der");
const COLLATERAL: &[u8] = include_bytes!("../../tests/fixtures/kubetee/collateral.json");
const TEST_ROOT: &[u8] = include_bytes!("../../tests/fixtures/kubetee/test_ca.der");
const TEST_LEAF: &[u8] = include_bytes!("../../tests/fixtures/kubetee/test_leaf.der");
const TEST_KEY: &[u8] = include_bytes!("../../tests/fixtures/kubetee/test_leaf_key.pk8");
/// A P-256 leaf and its key: the per-boot key every synthetic binding names,
/// so the binding leaf carries the quote-bound key (TLS-key custody).
const CUSTODY_LEAF: &[u8] = include_bytes!("../../tests/fixtures/kubetee/custody_leaf.der");
const CUSTODY_KEY: &[u8] = include_bytes!("../../tests/fixtures/kubetee/custody_leaf_key.pk8");
/// One live `GET /v1/attestation` response (2026-12-08, pod
/// `litellm-b7b8c4497-f8p85`) and the leaf of the TLS connection that served
/// it, whose key is the quote-bound per-boot key.
const SNP_CAPTURE: &[u8] = include_bytes!("../../tests/fixtures/kubetee/snp/v2-snp-custody.json");
const SNP_CAPTURE_LEAF: &[u8] =
    include_bytes!("../../tests/fixtures/kubetee/snp/custody-session-leaf.der");
/// The signed measurements document that lists [`SNP_CAPTURE`]'s release.
const SNP_CAPTURE_REFERENCE: &[u8] =
    include_bytes!("../../tests/fixtures/kubetee/snp/tee-measurements-v74.json");
/// The earlier capture, served under a TLS key released to the guest rather
/// than generated in it, and the leaf it was served under.
const SNP_PRE_CUSTODY_CAPTURE: &[u8] =
    include_bytes!("../../tests/fixtures/kubetee/snp/v2-snp-live.json");
const SNP_PRE_CUSTODY_LEAF: &[u8] =
    include_bytes!("../../tests/fixtures/kubetee/snp/session-leaf.der");
/// `https://kdsintf.amd.com/vcek/v1/Genoa/crl`, fetched 2026-12-11.
const AMD_GENOA_CRL: &[u8] =
    include_bytes!("../../tests/fixtures/kubetee/snp/collateral/amd-genoa-crl.der");
/// The receipt this code writes for the capture above; see the fixture README.
const SNP_RECEIPT: &[u8] =
    include_bytes!("../../tests/fixtures/kubetee/snp/appraisal-receipt-v1.json");

static CAPTURED_RELEASE_APPROVALS: LazyLock<Box<[reference::ReferenceMeasurement]>> =
    LazyLock::new(|| {
        let report = captured_snp_report();
        vec![reference::ReferenceMeasurement {
            measurement: report.measurement,
            host_data: report.host_data,
        }]
        .into_boxed_slice()
    });

fn captured_release_approvals() -> &'static [reference::ReferenceMeasurement] {
    CAPTURED_RELEASE_APPROVALS.as_ref()
}

const FIRST_EVENT: &[u8] = b"data: {\"choices\":[]}\n\n";
const SSE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\ndata: [DONE]\n\n";

/// The fixed DER `SubjectPublicKeyInfo` header for an uncompressed P-256 key
/// (RFC 5480 `id-ecPublicKey` + `prime256v1`), followed by the 65-byte SEC1
/// point. Total DER is 91 bytes.
const P256_SPKI_HEADER: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

fn payload() -> TdxFixture {
    serde_json::from_slice(ATTESTATION).unwrap()
}

fn fixture_nonce() -> [u8; 32] {
    hex::decode(payload().nonce).unwrap().try_into().unwrap()
}

fn collateral() -> dcap_qvl::QuoteCollateralV3 {
    serde_json::from_slice(COLLATERAL).unwrap()
}

fn quote() -> Vec<u8> {
    STANDARD.decode(payload().quote).unwrap()
}

fn claims() -> QuoteClaims {
    tee_evidence::verify_signature_chain(&quote(), collateral(), FIXTURE_NOW).unwrap()
}

fn td_mut(claims: &mut QuoteClaims) -> &mut TDReport10 {
    match &mut claims.report {
        Report::TD10(td) => td,
        Report::TD15(td) => &mut td.base,
        Report::SgxEnclave(_) => unreachable!("fixture is a TDX quote"),
    }
}

fn fixture_time() -> DateTime<Utc> {
    DateTime::from_timestamp(i64::try_from(FIXTURE_NOW).unwrap(), 0).unwrap()
}

/// A per-boot generated P-256 key, the DER SPKI the quote binds, and its raw
/// uncompressed point.
struct PerBootKey {
    pair: EcdsaKeyPair,
    pkix: Vec<u8>,
    point: Vec<u8>,
}

impl PerBootKey {
    fn generate(alg: &'static ring::signature::EcdsaSigningAlgorithm) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
        let point = pair.public_key().as_ref().to_vec();
        let mut pkix = P256_SPKI_HEADER.to_vec();
        pkix.extend_from_slice(&point);
        Self { pair, pkix, point }
    }

    fn es256() -> Self {
        Self::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
    }

    /// The fixture key [`CUSTODY_LEAF`] carries, signing with `alg`.
    fn custody_with(alg: &'static ring::signature::EcdsaSigningAlgorithm) -> Self {
        let pair = EcdsaKeyPair::from_pkcs8(alg, CUSTODY_KEY, &SystemRandom::new()).unwrap();
        let point = pair.public_key().as_ref().to_vec();
        let mut pkix = P256_SPKI_HEADER.to_vec();
        pkix.extend_from_slice(&point);
        Self { pair, pkix, point }
    }

    fn custody() -> Self {
        Self::custody_with(&ECDSA_P256_SHA256_ASN1_SIGNING)
    }

    /// Sign the quote-bound 64-byte `report_data` (DER encoding).
    fn possession(&self, report_data: &[u8; 64]) -> KeyPossession {
        let signature = self.pair.sign(&SystemRandom::new(), report_data).unwrap();
        KeyPossession {
            input: binding::POSSESSION_INPUT.to_owned(),
            alg: binding::POSSESSION_ALG.to_owned(),
            signature_b64: STANDARD.encode(signature.as_ref()),
        }
    }
}

/// The v2 binding inputs and derived artifacts for a nonce and bound key.
struct V2Binding {
    keyset: Value,
    digest: String,
    statement: String,
    report_data: [u8; 64],
    bound_key: Vec<u8>,
    not_after: DateTime<Utc>,
}

fn keyset_for(leaf: &[u8], not_after: &str, key: &PerBootKey) -> Value {
    let (_, certificate) = x509_parser::parse_x509_certificate(leaf).unwrap();
    serde_json::json!({
        "subject": format!("{}/{HOST_NAME}", binding::PURPOSE),
        "not_after": not_after,
        "tls_public_keys": [{
            "domain": HOST_NAME,
            "spki_sha256": hex::encode(Sha256::digest(certificate.public_key().raw)),
        }],
        "signing_keys": [],
        "e2ee_keys": [],
        "phase6_key_attestation": [{
            "domain": HOST_NAME,
            "key_type": binding::KEY_PURPOSE,
            "pkix_pubkey_b64url": URL_SAFE_NO_PAD.encode(&key.pkix),
            "purpose": binding::PURPOSE,
        }],
    })
}

/// Build a self-consistent v2 binding around `key` for `nonce`, with the
/// `report_data` the quote commits (or the derived one when `None`).
fn v2_binding_with(
    key: &PerBootKey,
    nonce: &str,
    leaf: &[u8],
    not_after: &str,
    report_data: Option<[u8; 64]>,
) -> V2Binding {
    v2_binding_of_keyset(
        key,
        nonce,
        keyset_for(leaf, not_after, key),
        not_after,
        report_data,
    )
}

/// [`v2_binding_with`] around an explicit `keyset`, as the gateway mints it:
/// the hashed context ends in that keyset's digest.
fn v2_binding_of_keyset(
    key: &PerBootKey,
    nonce: &str,
    keyset: Value,
    not_after: &str,
    report_data: Option<[u8; 64]>,
) -> V2Binding {
    let digest = binding::keyset_digest(&keyset).unwrap();
    let context = binding::keyset_context(&digest);
    let pkix_b64url = URL_SAFE_NO_PAD.encode(&key.pkix);
    let statement =
        binding::report_data_statement_v2(&digest, nonce, &pkix_b64url, &context).unwrap();
    let raw_nonce = binding::bytes_from_hex32(&binding::normalize_nonce(nonce).unwrap()).unwrap();
    let report_data = match report_data {
        Some(report_data) => report_data,
        None => binding::report_data_v2(&key.pkix, &raw_nonce, &context).unwrap(),
    };
    V2Binding {
        keyset,
        digest,
        statement,
        report_data,
        bound_key: key.point.clone(),
        not_after: not_after.parse().unwrap(),
    }
}

fn binding_of(v2: &V2Binding) -> Binding {
    Binding {
        report_data: v2.report_data,
        bound_key: v2.bound_key.clone(),
        not_after: v2.not_after,
    }
}

/// The JSON body a v2 response serves for `v2`, with a `key_possession`
/// proof signed by `key` over the quote-bound `report_data`.
fn v2_body(v2: &V2Binding, nonce: &str, possession: Option<KeyPossession>) -> Vec<u8> {
    let mut payload: Value = serde_json::from_slice(ATTESTATION).unwrap();
    payload["nonce"] = Value::from(nonce.to_owned());
    payload["spec_version"] = Value::from(binding::PURPOSE);
    payload["report_data_input"] = Value::from(binding::PURPOSE);
    payload["keyset"] = v2.keyset.clone();
    payload["bindings"] = serde_json::json!({
        "version": binding::PURPOSE,
        "report_data_statement": v2.statement,
        "keyset_digest": v2.digest,
    });
    if let Some(possession) = possession {
        payload["key_possession"] = serde_json::json!({
            "input": possession.input,
            "alg": possession.alg,
            "signature_b64": possession.signature_b64,
        });
    } else {
        payload["key_possession"] = Value::Null;
    }
    serde_json::to_vec(&payload).unwrap()
}

/// A v2 attestation payload with a `key_possession` proof under `key`.
fn v2_payload(v2: &V2Binding, key: &PerBootKey, nonce: &str) -> TdxFixture {
    let body = v2_body(v2, nonce, Some(key.possession(&v2.report_data)));
    serde_json::from_slice(&body).unwrap()
}

/// Verify `payload` against `nonce` and the recorded quote's real chain, with
/// the quote's `report_data` set to `v2`'s binding (the only substitution).
fn verify_with_v2(payload: &TdxFixture, nonce: &str, v2: &V2Binding) -> Result<Measurements> {
    let mut claims = claims();
    td_mut(&mut claims).report_data = v2.report_data;
    verify_attestation(payload, nonce, &claims, FIXTURE_NOW, &binding_of(v2))
}

fn failure(result: Result<Measurements>) -> String {
    format!("{:#}", result.unwrap_err())
}

/// The cross-language derivation KAT (shared with `kubetee_binding.py` and
/// `kubetee-attestation-verifier`): the frozen `report_data` for a known
/// `(pkix, nonce, context)` transcript.
#[test]
fn the_v2_report_data_matches_the_cross_language_kat() {
    let pkix = hex::decode(
        "302a300506032b6570032100000102030405060708090a0b0c0d0e0f\
         101112131415161718191a1b1c1d1e1f",
    )
    .unwrap();
    let nonce = [0xaa_u8; 32];
    let rd = binding::report_data_v2(&pkix, &nonce, "kubetee-test-context").unwrap();
    assert_eq!(
        hex::encode(rd),
        "7c7f82da79e64d00bb228bf3bd7075ea31b938759d00162f1f1d83021f245e24\
         eff25929ec5761309dbbc014119dc4c000000000000000000000000000000000"
            .replace(char::is_whitespace, "")
    );
}

/// The end-to-end shape: a v2 response binds the per-boot key and its
/// `key_possession` verifies under that key.
#[test]
fn the_live_hardware_evidence_verifies_offline_under_a_v2_binding() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let payload = v2_payload(&v2, &key, &nonce);
    let measurements = verify_with_v2(&payload, &nonce, &v2).unwrap();
    assert_eq!(measurements.rtmrs[3], [0; 48], "RTMR3 carries no events");
    assert_ne!(measurements.rtmrs[2], [0; 48]);
    // The quote-bound report_data is the v2 derivation.
    assert_eq!(
        v2.report_data[..48],
        binding::report_data_v2(
            &key.pkix,
            &binding::bytes_from_hex32(&nonce).unwrap(),
            &binding::keyset_context(&v2.digest)
        )
        .unwrap()[..48]
    );
    assert!(v2.report_data[48..].iter().all(|b| *b == 0));
}

#[test]
fn the_binding_binds_the_per_boot_key() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let (bound, _) = BindingGuard::run(
        &v2_body(&v2, &nonce, Some(key.possession(&v2.report_data))),
        &nonce,
        CUSTODY_LEAF,
        fixture_time(),
    )
    .unwrap();
    assert_eq!(bound.report_data, v2.report_data);
    assert_eq!(bound.bound_key, key.point);
    assert_eq!(bound.not_after, v2.not_after);
}

#[test]
fn a_response_without_its_v2_fields_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let mut body: Value = serde_json::from_slice(&v2_body(&v2, &nonce, None)).unwrap();
    let fields = body.as_object_mut().unwrap();
    fields.remove("keyset");
    fields.remove("bindings");
    let error = BindingGuard::run(
        &serde_json::to_vec(&body).unwrap(),
        &nonce,
        CUSTODY_LEAF,
        fixture_time(),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("no kubetee.attestation.v2 binding"));
}

#[test]
fn a_half_v2_response_fails_closed() {
    let body = br#"{"nonce":"cf954b673d4aa6e859a1ac77f9442cd217de4f3e39c95aebcc8bf6652abafe6a","keyset":{}}"#;
    let error =
        BindingGuard::run(body, &payload().nonce, CUSTODY_LEAF, fixture_time()).unwrap_err();
    assert!(format!("{error:#}").contains("half a v2 binding"));
}

#[test]
fn a_non_v2_version_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let mut body: Value = serde_json::from_slice(&v2_body(&v2, &nonce, None)).unwrap();
    body["bindings"]["version"] = Value::from("kubetee.attestation.v1");
    let error = BindingGuard::run(
        &serde_json::to_vec(&body).unwrap(),
        &nonce,
        CUSTODY_LEAF,
        fixture_time(),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("version"));
}

/// Anti-downgrade: a statement re-serialized outside canonical JCS is not the
/// derivation's fixed point and is rejected.
#[test]
fn a_non_canonical_v2_statement_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    // Shuffle key order + add whitespace: valid JSON, not canonical JCS.
    let reordered = format!(
        r#"{{"purpose":"{}","pkix_pubkey_b64url":"{pkix}","nonce":"{nonce}","keyset_digest":"{digest}","context":"{ctx}"}}"#,
        binding::PURPOSE,
        pkix = URL_SAFE_NO_PAD.encode(&key.pkix),
        digest = v2.digest,
        ctx = binding::keyset_context(&v2.digest),
    );
    let mut body: Value = serde_json::from_slice(&v2_body(&v2, &nonce, None)).unwrap();
    body["bindings"]["report_data_statement"] = Value::from(reordered);
    let error = BindingGuard::run(
        &serde_json::to_vec(&body).unwrap(),
        &nonce,
        CUSTODY_LEAF,
        fixture_time(),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("canonical JCS"));
}

/// The cross-language vector for the keyset-bound context (shared with
/// `kubetee_binding.py`): the digest of the vector keyset, the context it
/// yields, and the `report_data` that context hashes to.
#[test]
fn the_keyset_bound_context_matches_the_cross_language_kat() {
    let keyset = serde_json::json!({
        "not_after": "2030-01-01T00:00:00Z",
        "subject": "kubetee.attestation.v2/test-vector",
        "tls_public_keys": [{"domain": "llm.kubetee.ai", "spki_sha256": "0".repeat(64)}],
    });
    let digest = binding::keyset_digest(&keyset).unwrap();
    assert_eq!(
        digest,
        "sha256:7a0aaf897b9ab66db76d186bfcb7f13aaa64f6e7cc3ec6737b07fbaf79be659c"
    );
    assert_eq!(
        binding::keyset_context(&digest),
        "llm.kubetee.ai/tls-possession/\
         sha256:7a0aaf897b9ab66db76d186bfcb7f13aaa64f6e7cc3ec6737b07fbaf79be659c"
    );
    let pkix = hex::decode(
        "302a300506032b6570032100000102030405060708090a0b0c0d0e0f\
         101112131415161718191a1b1c1d1e1f",
    )
    .unwrap();
    let context = format!("kubetee-test-context/{digest}");
    let rd = binding::report_data_v2(&pkix, &[0xaa_u8; 32], &context).unwrap();
    assert_eq!(
        hex::encode(rd),
        "1a32beb4a7694118c0faac67059730d602416c4e890c0d6a6ceb8e47b0652397\
         7475adef3dd9548d33f6a5325606a0e300000000000000000000000000000000"
    );
}

/// The pre-fix wire form: a fixed context that names no keyset. It is
/// self-consistent, and nothing the hardware signs covers the TLS key.
#[test]
fn a_context_that_does_not_commit_the_keyset_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let mut v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let pkix = URL_SAFE_NO_PAD.encode(&key.pkix);
    for context in [
        "llm.kubetee.ai/tls-possession".to_owned(),
        format!("llm.kubetee.ai/tls-possession/sha256:{}", "0".repeat(64)),
        format!("other.example/tls-possession/{}", v2.digest),
    ] {
        v2.statement =
            binding::report_data_statement_v2(&v2.digest, &nonce, &pkix, &context).unwrap();
        let error = BindingGuard::run(
            &v2_body(&v2, &nonce, None),
            &nonce,
            CUSTODY_LEAF,
            fixture_time(),
        )
        .unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "v2 statement context does not commit the served keyset",
            "{context}"
        );
    }
}

/// The relay this binding exists to stop: an endpoint outside the guest
/// terminates TLS on its own key, forwards the nonce to a genuine guest, and
/// returns that guest's evidence beside a keyset naming the relay's key.
#[test]
fn a_keyset_swapped_for_a_relays_serving_key_does_not_match_the_quote() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let guest = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let relay = v2_binding_with(&key, &nonce, SESSION_LEAF, "2026-12-01T00:00:00Z", None);
    assert_ne!(guest.digest, relay.digest);

    // The relay's keyset under the guest's signed statement: the statement
    // names the guest's keyset, so the served keyset is not the one it binds.
    let mut mixed = v2_binding_with(&key, &nonce, SESSION_LEAF, "2026-12-01T00:00:00Z", None);
    mixed.statement.clone_from(&guest.statement);
    let error = BindingGuard::run(
        &v2_body(&mixed, &nonce, None),
        &nonce,
        SESSION_LEAF,
        fixture_time(),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("names a different keyset digest"));

    // A statement rewritten for the relay's keyset is self-consistent, but
    // the relay's serving key is not the quote-bound key.
    let error = BindingGuard::run(
        &v2_body(&relay, &nonce, None),
        &nonce,
        SESSION_LEAF,
        fixture_time(),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("TLS key custody"),
        "{error:#}"
    );
    // Past custody, it would still derive a report_data the guest's hardware
    // never signed.
    let bound = binding_of(&relay);
    assert_ne!(bound.report_data, guest.report_data);
    let payload = v2_payload(&relay, &key, &nonce);
    let mut claims = claims();
    td_mut(&mut claims).report_data = guest.report_data;
    let result = verify_attestation(&payload, &nonce, &claims, FIXTURE_NOW, &bound);
    assert!(format!("{:#}", result.unwrap_err())
        .contains("report_data is not the kubetee.attestation.v2 binding"));
}

#[test]
fn v2_keyset_requires_the_serving_subject() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let valid = keyset_for(CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, &key);
    for subject in [
        None,
        Some("kubetee.attestation.v1/llm.kubetee.ai"),
        Some("kubetee.attestation.v2/other.example"),
    ] {
        let mut keyset = valid.clone();
        if let Some(subject) = subject {
            keyset["subject"] = subject.into();
        } else {
            keyset.as_object_mut().unwrap().remove("subject");
        }
        // Recompute the digest and context so only the subject is wrong.
        let v2 = v2_binding_of_keyset(&key, &nonce, keyset, TEST_KEYSET_NOT_AFTER, None);
        let result = BindingGuard::run(
            &v2_body(&v2, &nonce, None),
            &nonce,
            CUSTODY_LEAF,
            fixture_time(),
        );
        assert!(result.is_err(), "accepted subject {subject:?}");
        assert!(result.unwrap_err().to_string().contains("keyset subject"));
    }
}

/// The keyset's own entry for the per-boot key must be the key the statement
/// binds, typed as the per-boot evidence key for this host.
#[test]
fn a_keyset_whose_bound_key_entry_is_absent_or_differs_fails_closed() {
    let key = PerBootKey::custody();
    let other = PerBootKey::es256();
    let nonce = hex::encode(fixture_nonce());
    let entry = |field: &str, value: Value| {
        let mut keyset = keyset_for(CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, &key);
        keyset["phase6_key_attestation"][0][field] = value;
        keyset
    };
    let mut absent = keyset_for(CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, &key);
    absent
        .as_object_mut()
        .unwrap()
        .remove("phase6_key_attestation");
    let mut twice = keyset_for(CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, &key);
    let duplicate = twice["phase6_key_attestation"][0].clone();
    twice["phase6_key_attestation"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    let cases = [
        (absent, "keyset has no single phase6_key_attestation entry"),
        (twice, "keyset has no single phase6_key_attestation entry"),
        (
            entry(
                "pkix_pubkey_b64url",
                Value::from(URL_SAFE_NO_PAD.encode(&other.pkix)),
            ),
            "keyset entry names a different key than the statement",
        ),
        (
            entry("key_type", Value::from("tls-serving")),
            "keyset entry has key_type",
        ),
        (
            entry("purpose", Value::from("kubetee.attestation.v1")),
            "keyset entry has purpose",
        ),
        (
            entry("domain", Value::from("other.example")),
            "keyset entry has domain",
        ),
    ];
    for (keyset, expected) in cases {
        let v2 = v2_binding_of_keyset(&key, &nonce, keyset, TEST_KEYSET_NOT_AFTER, None);
        let error = BindingGuard::run(
            &v2_body(&v2, &nonce, None),
            &nonce,
            CUSTODY_LEAF,
            fixture_time(),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains(expected),
            "{expected}: {error:#}"
        );
    }
}

#[test]
fn a_statement_bound_to_a_different_key_reproduces_a_different_report_data() {
    let key = PerBootKey::custody();
    let other = PerBootKey::es256();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let other_v2 = v2_binding_with(&other, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    assert_ne!(v2.report_data, other_v2.report_data);
    // A possession proof under the other key must not verify against `v2`.
    let payload = v2_payload(&v2, &key, &nonce);
    let mut tampered = payload.clone();
    tampered.key_possession = Some(other.possession(&v2.report_data));
    assert!(failure(verify_with_v2(&tampered, &nonce, &v2)).contains("does not verify"));
}

#[test]
fn a_key_possession_over_a_different_report_data_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let payload = v2_payload(&v2, &key, &nonce);
    // Sign the wrong bytes (another key's report_data) under the right key.
    let other = PerBootKey::es256();
    let wrong = binding::report_data_v2(
        &other.pkix,
        &binding::bytes_from_hex32(&nonce).unwrap(),
        &binding::keyset_context(&v2.digest),
    )
    .unwrap();
    let mut tampered = payload.clone();
    tampered.key_possession = Some(key.possession(&wrong));
    assert!(failure(verify_with_v2(&tampered, &nonce, &v2)).contains("does not verify"));
}

#[test]
fn a_missing_key_possession_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let mut payload = v2_payload(&v2, &key, &nonce);
    payload.key_possession = None;
    assert!(failure(verify_with_v2(&payload, &nonce, &v2)).contains("no key_possession"));
}

#[test]
fn a_key_possession_naming_the_wrong_input_or_algorithm_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let payload = v2_payload(&v2, &key, &nonce);

    let mut wrong_input = payload.clone();
    let mut p = key.possession(&v2.report_data);
    p.input = "nonce".to_owned();
    wrong_input.key_possession = Some(p);
    assert!(failure(verify_with_v2(&wrong_input, &nonce, &v2)).contains("input is"));

    let mut wrong_alg = payload.clone();
    let mut p = key.possession(&v2.report_data);
    p.alg = "RS256".to_owned();
    wrong_alg.key_possession = Some(p);
    assert!(failure(verify_with_v2(&wrong_alg, &nonce, &v2)).contains("signature is"));
}

#[test]
fn a_quote_carrying_the_sha512_nonce_construction_fails_the_binding() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let payload = v2_payload(&v2, &key, &nonce);
    let mut claims = claims();
    let mut legacy = [0_u8; 64];
    legacy[..32].copy_from_slice(&Sha256::digest(nonce.as_bytes()));
    td_mut(&mut claims).report_data = legacy;
    let result = verify_attestation(&payload, &nonce, &claims, FIXTURE_NOW, &binding_of(&v2));
    assert!(format!("{:#}", result.unwrap_err()).contains("report_data"));
}

#[test]
fn a_different_echoed_nonce_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let mut payload = v2_payload(&v2, &key, &nonce);
    payload.nonce = hex::encode([7_u8; 32]);
    assert!(failure(verify_with_v2(&payload, &nonce, &v2)).contains("echoed a different nonce"));
}

#[test]
fn an_uppercased_echo_is_not_the_nonce_sent() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let mut payload = v2_payload(&v2, &key, &nonce);
    payload.nonce = nonce.to_uppercase();
    assert!(failure(verify_with_v2(&payload, &nonce, &v2)).contains("echoed a different nonce"));
}

#[test]
fn a_replayed_response_under_a_new_nonce_fails_the_statement() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let body = v2_body(&v2, &nonce, None);
    let fresh = hex::encode([9_u8; 32]);
    let error = BindingGuard::run(&body, &fresh, CUSTODY_LEAF, fixture_time()).unwrap_err();
    assert!(format!("{error:#}").contains("names a different nonce"));
}

#[test]
fn a_served_keyset_for_another_serving_key_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let mut v2 = v2_binding_with(&key, &nonce, SESSION_LEAF, TEST_KEYSET_NOT_AFTER, None);
    // Name a keyset built for a different leaf's key.
    v2.keyset = keyset_for(CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, &key);
    v2.digest = binding::keyset_digest(&v2.keyset).unwrap();
    let error = BindingGuard::run(
        &v2_body(&v2, &nonce, None),
        &nonce,
        SESSION_LEAF,
        fixture_time(),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("serving key"));
}

#[test]
fn an_expired_keyset_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, "2000-01-01T00:00:00Z", None);
    let error = BindingGuard::run(
        &v2_body(&v2, &nonce, None),
        &nonce,
        CUSTODY_LEAF,
        fixture_time(),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("expired"));
}

#[test]
fn a_binding_expires_at_its_deadline_including_after_verification_work() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let deadline = "2026-12-01T00:00:00.123456789Z"
        .parse::<DateTime<Utc>>()
        .unwrap();
    let v2 = v2_binding_with(
        &key,
        &nonce,
        CUSTODY_LEAF,
        "2026-12-01T00:00:00.123456789Z",
        None,
    );
    let before = deadline - chrono::Duration::nanoseconds(1);
    let (binding, _) =
        BindingGuard::run(&v2_body(&v2, &nonce, None), &nonce, CUSTODY_LEAF, before).unwrap();
    assert_eq!(binding.not_after, deadline);
    binding.ensure_current(before).unwrap();
    for now in [deadline, deadline + chrono::Duration::nanoseconds(1)] {
        assert!(binding
            .ensure_current(now)
            .unwrap_err()
            .to_string()
            .contains("expired"));
        assert!(
            BindingGuard::run(&v2_body(&v2, &nonce, None), &nonce, CUSTODY_LEAF, now)
                .unwrap_err()
                .to_string()
                .contains("expired")
        );
    }
}

#[test]
fn an_sgx_report_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let payload = v2_payload(&v2, &key, &nonce);
    let mut claims = claims();
    claims.report = Report::SgxEnclave(EnclaveReport {
        cpu_svn: [0; 16],
        misc_select: 0,
        reserved1: [0; 28],
        attributes: [0; 16],
        mr_enclave: [0; 32],
        reserved2: [0; 32],
        mr_signer: [0; 32],
        reserved3: [0; 96],
        isv_prod_id: 0,
        isv_svn: 0,
        reserved4: [0; 60],
        report_data: [0; 64],
    });
    let result = verify_attestation(&payload, &nonce, &claims, FIXTURE_NOW, &binding_of(&v2));
    assert!(format!("{:#}", result.unwrap_err()).contains("SGX"));
}

#[test]
fn a_tcb_below_up_to_date_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let payload = v2_payload(&v2, &key, &nonce);
    let mut claims = claims();
    claims.platform.tcb_level.tcb_status = TcbStatus::SWHardeningNeeded;
    td_mut(&mut claims).report_data = v2.report_data;
    let result = verify_attestation(&payload, &nonce, &claims, FIXTURE_NOW, &binding_of(&v2));
    assert!(format!("{:#}", result.unwrap_err()).contains("TCB"));
}

#[test]
fn a_debug_td_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let payload = v2_payload(&v2, &key, &nonce);
    let mut claims = claims();
    td_mut(&mut claims).td_attributes[0] |= 1;
    td_mut(&mut claims).report_data = v2.report_data;
    let result = verify_attestation(&payload, &nonce, &claims, FIXTURE_NOW, &binding_of(&v2));
    assert!(format!("{:#}", result.unwrap_err()).contains("debug"));
}

#[test]
fn a_missing_event_log_fails_closed() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let mut payload = v2_payload(&v2, &key, &nonce);
    payload.cc_eventlog = None;
    assert!(failure(verify_with_v2(&payload, &nonce, &v2)).contains("cc_eventlog"));
}

#[test]
fn a_tampered_event_log_does_not_replay() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let mut payload = v2_payload(&v2, &key, &nonce);
    let mut log = STANDARD
        .decode(payload.cc_eventlog.as_deref().unwrap())
        .unwrap();
    let first_record = 32 + u32::from_le_bytes(log[28..32].try_into().unwrap()) as usize;
    log[first_record + 12 + 2] ^= 1;
    payload.cc_eventlog = Some(STANDARD.encode(log));
    assert!(failure(verify_with_v2(&payload, &nonce, &v2)).contains("RTMR0"));
}

#[test]
fn an_rtmr3_extended_without_events_does_not_replay() {
    let key = PerBootKey::custody();
    let nonce = hex::encode(fixture_nonce());
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    let payload = v2_payload(&v2, &key, &nonce);
    let mut claims = claims();
    td_mut(&mut claims).rt_mr3[0] ^= 1;
    td_mut(&mut claims).report_data = v2.report_data;
    let result = verify_attestation(&payload, &nonce, &claims, FIXTURE_NOW, &binding_of(&v2));
    assert!(format!("{:#}", result.unwrap_err()).contains("RTMR3"));
}

#[test]
fn the_model_list_is_narrowed_to_verified_chat_and_media_models() {
    let list = serde_json::json!({"object": "list", "data": [
        {"id": "moonshotai/kimi-k3.1-pro-tee", "object": "model"},
        {"id": "moonshotai/kimi-k3.1-pro", "object": "model"},
        {"id": "z-ai/glm-5.3-tee", "object": "model"},
        {"id": "minimaxai/minimax-h3-image-tee", "object": "model"},
        {"id": "minimax/h3", "object": "model"},
        {"id": "black-forest-labs/flux.2-klein-4b", "object": "model"},
        {"id": "all-proxy-models", "object": "model"},
        {"id": "decisionmodels/reax-1.4-tee", "object": "model"},
        {"id": "minimaxai/minimax-h3-tee", "object": "model"},
        {"id": "xiaomi/mimo-v2.6-pro-tee", "object": "model"},
    ]});
    let served = served_targets(&list).unwrap();
    assert_eq!(
        served["data"],
        serde_json::json!([
            {"id": "moonshotai/kimi-k3.1-pro-tee", "object": "model"},
            {"id": "minimaxai/minimax-h3-image-tee", "object": "model"},
            {"id": "minimaxai/minimax-h3-tee", "object": "model"},
        ])
    );
}

#[test]
fn narrowing_requires_a_complete_catalog_even_for_filtered_entries() {
    for invalid in [
        serde_json::json!({}),
        serde_json::json!({"data": [{"id": TARGETS[0]}, {"object": "model"}]}),
        serde_json::json!({"data": [], "has_more": true}),
        serde_json::json!({"data": [], "error": "failed"}),
    ] {
        let error = served_targets(&invalid).unwrap_err();
        assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
    }
}

/// The `KubeTEE` gateway chat model gm sources; its id ends in `-tee`.
const GATEWAY_MODELS: [&str; 1] = ["moonshotai/kimi-k3.1-pro-tee"];
const GATEWAY_IMAGE_MODELS: [&str; 1] = ["minimaxai/minimax-h3-image-tee"];
const GATEWAY_VIDEO_MODELS: [&str; 1] = ["minimaxai/minimax-h3-tee"];

/// Ids the gateway no longer serves, gateway models gm does not source, and
/// the image and video models, which are never chat targets.
const NOT_TARGETS: [&str; 20] = [
    "z-ai/glm-5.2",
    "z-ai/glm-5.3",
    "z-ai/glm-5.3-flash",
    "deepseek/deepseek-v4.1-flash",
    "deepseek/deepseek-v4.1-flash-1017",
    "moonshotai/kimi-k3",
    "moonshotai/kimi-k3.1-pro",
    "xiaomi/mimo-v2.6-pro",
    "z-ai/glm-5.2-tee",
    "deepseek/deepseek-v4.1-flash-tee",
    "qwen/qwen3.8-27b-tee",
    "sentence-transformers/all-minilm-l6-v2-tee",
    "z-ai/glm-5.3-tee",
    "z-ai/glm-5.3-flash-tee",
    "deepseek/deepseek-v4.1-flash-1017-tee",
    "moonshotai/kimi-k3-tee",
    "xiaomi/mimo-v2.6-pro-tee",
    "decisionmodels/reax-1.4-tee",
    "minimaxai/minimax-h3-tee",
    "minimaxai/minimax-h3-image-tee",
];

#[test]
fn the_targets_are_exactly_the_gateway_chat_and_media_models() {
    assert_eq!(TARGETS.as_slice(), GATEWAY_MODELS.as_slice());
    assert_eq!(IMAGE_MODELS.as_slice(), GATEWAY_IMAGE_MODELS.as_slice());
    assert_eq!(VIDEO_MODELS.as_slice(), GATEWAY_VIDEO_MODELS.as_slice());
    for name in NOT_TARGETS {
        assert!(!TARGETS.contains(&name), "{name}");
    }
}

#[tokio::test]
async fn a_source_route_reaches_the_gateway_as_the_model_it_names() {
    // A route `kubetee/<id>` selects `<id>`, and `<id>` is the gateway model
    // the body carries upstream. Nothing maps one to the other.
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    for selector in GATEWAY_MODELS {
        let (status, _) = round_trip(&verifier, selector).await;
        assert_eq!(status, StatusCode::OK, "{selector}");
    }
    let sent: Vec<String> = upstream
        .chat_bodies
        .lock()
        .unwrap()
        .iter()
        .map(|body| {
            let body: Value = serde_json::from_slice(body).unwrap();
            body["model"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(sent, GATEWAY_MODELS);
}

#[tokio::test]
async fn a_name_the_gateway_no_longer_serves_is_refused_before_any_connection() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    for selector in NOT_TARGETS {
        assert!(
            verifier.forward(chat(selector)).await.is_err(),
            "{selector}"
        );
    }
    tokio::task::yield_now().await;
    assert_eq!(counts(&upstream), (0, 0, 0));
}

#[test]
fn the_upstream_request_carries_no_supplier_or_selector_header() {
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v1/chat/completions")
        .header(SELECTOR_HEADER, TARGETS[0])
        .header("x-kubetee-nonce", "buyer-chosen")
        .header("x-kubetee-anything", "buyer")
        .header("x-litellm-tags", "buyer")
        .header("connection", "keep-alive")
        .body(Body::empty())
        .unwrap();
    let upstream = upstream_request(request, RequestKind::Chat).unwrap();
    assert_no_supplier_headers(upstream.headers());
    assert!(!upstream.headers().contains_key(SELECTOR_HEADER));
    assert!(!upstream.headers().contains_key("connection"));
    assert_eq!(upstream.headers()[HOST], HOST_NAME);
}

// ---- End to end against a local TLS upstream ----

#[derive(Clone, Copy)]
enum Chat {
    Served,
    Slow,
    Unauthorized,
    Dropped,
    /// The model list sends headers and half its body, then nothing.
    StalledModelList,
    RangedCatalog,
    EncodedCatalog,
    ModelList(u16, &'static str),
    /// The response sends its first frame, then nothing more.
    FirstEventOnly,
    /// The chat sends one event, then supplier and ordinary trailers.
    Trailed,
    /// The supplier returns an HTTP error for a submitted request.
    Unavailable,
    Redirect,
    /// A video content response arrives in two large frames.
    LargeMediaContent,
}

#[derive(Clone, Copy)]
enum Evidence {
    Genuine,
    Ranged,
    Encoded,
    Tdx,
    Snp,
    SnpMissingInitData,
    SnpMissingReportData,
    MalformedReportData,
    WrongReportInput,
    MissingField(&'static str),
    PositionalProof,
    ActualTestLeaf,
    Unavailable,
    /// The recorded pre-ACME SNP capture: genuine hardware evidence served
    /// under a TLS key that is not its quote-bound key.
    SnpPreCustody,
    /// Headers and half the body, then nothing.
    Stalled,
}

struct Upstream {
    evidence: Evidence,
    chat: Chat,
    accepts: AtomicUsize,
    attestations: AtomicUsize,
    chats: AtomicUsize,
    media_requests: AtomicUsize,
    model_lists: AtomicUsize,
    handshakes: Mutex<Vec<rustls::HandshakeKind>>,
    chat_headers: Mutex<Vec<HeaderMap>>,
    /// Every chat request body, as the gateway received it.
    chat_bodies: Mutex<Vec<Bytes>>,
    media_routes: Mutex<Vec<String>>,
    media_headers: Mutex<Vec<HeaderMap>>,
    media_bodies: Mutex<Vec<Bytes>>,
    /// Every attestation request's query, headers and body length.
    attestation_requests: Mutex<Vec<(String, HeaderMap, usize)>>,
}

/// The per-boot key + v2 binding the local upstream serves for the test leaf
/// and the fixture nonce.
struct TestBinding {
    key: PerBootKey,
    v2: V2Binding,
    nonce: String,
}

/// A v2 binding for the TDX fixture response, used only to reach the TDX
/// admission gate after the response binding itself has been checked.
static TEST_BINDING: LazyLock<TestBinding> = LazyLock::new(|| {
    let key = PerBootKey::custody_with(&ECDSA_P256_SHA256_FIXED_SIGNING);
    let nonce = payload().nonce.clone();
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    TestBinding { key, v2, nonce }
});

fn test_binding() -> &'static TestBinding {
    &TEST_BINDING
}

fn attestation_body(evidence: Evidence) -> Vec<u8> {
    if matches!(evidence, Evidence::SnpPreCustody) {
        return SNP_PRE_CUSTODY_CAPTURE.to_vec();
    }
    if matches!(
        evidence,
        Evidence::Genuine
            | Evidence::Snp
            | Evidence::SnpMissingInitData
            | Evidence::SnpMissingReportData
            | Evidence::MalformedReportData
            | Evidence::WrongReportInput
            | Evidence::MissingField(_)
            | Evidence::PositionalProof
            | Evidence::ActualTestLeaf
    ) {
        // Change just the named input in the otherwise valid capture.
        let mut packet: Value = serde_json::from_slice(SNP_CAPTURE).unwrap();
        if let Evidence::MissingField(field) = evidence {
            packet.as_object_mut().unwrap().remove(field).unwrap();
        }
        if matches!(evidence, Evidence::PositionalProof) {
            let proof = &packet["key_possession"];
            packet["key_possession"] =
                serde_json::json!([proof["input"], proof["alg"], proof["signature_b64"]]);
        }
        if matches!(evidence, Evidence::SnpMissingInitData) {
            packet["evidence"]
                .as_object_mut()
                .unwrap()
                .remove("vm_config");
        }
        if matches!(evidence, Evidence::WrongReportInput) {
            packet["report_data_input"] = "kubetee.attestation.v1".into();
        }
        if matches!(evidence, Evidence::MalformedReportData) {
            let field = &mut packet["evidence"]["quote_report_data"];
            let bytes = STANDARD.decode(field.as_str().unwrap()).unwrap();
            *field = format!("{}=", URL_SAFE_NO_PAD.encode(bytes)).into();
        }
        if matches!(evidence, Evidence::SnpMissingReportData) {
            packet["evidence"]
                .as_object_mut()
                .unwrap()
                .remove("quote_report_data");
        }
        return serde_json::to_vec(&packet).unwrap();
    }
    let served = test_binding();
    v2_body(
        &served.v2,
        &served.nonce,
        Some(served.key.possession(&served.v2.report_data)),
    )
}

type Reply = Response<Either<Full<Bytes>, Frames>>;

fn reply(status: u16, body: impl Into<Bytes>) -> Reply {
    Response::builder()
        .status(status)
        .body(Either::Left(Full::new(body.into())))
        .unwrap()
}

// Keep the expected prefixes independent of the production filter.
const EXPECTED_SUPPLIER_PREFIXES: [&str; 2] = ["x-kubetee-", "x-litellm-"];

/// The fixture upstream sets one header per supplier prefix on every reply.
fn with_supplier_headers(mut response: Reply) -> Reply {
    for prefix in EXPECTED_SUPPLIER_PREFIXES {
        let name = axum::http::HeaderName::try_from(format!("{prefix}fixture")).unwrap();
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static("supplier"));
    }
    response
}

fn assert_no_supplier_headers(headers: &HeaderMap) {
    let leaked = headers
        .keys()
        .filter(|name| {
            EXPECTED_SUPPLIER_PREFIXES
                .iter()
                .any(|prefix| name.as_str().starts_with(prefix))
        })
        .collect::<Vec<_>>();
    assert!(leaked.is_empty(), "supplier headers leaked: {leaked:?}");
}

/// A body that sends its frames in order, then ends or never sends another.
struct Frames {
    frames: std::collections::VecDeque<hyper::body::Frame<Bytes>>,
    then_stall: bool,
}

impl Frames {
    /// `first`, then nothing ever again.
    fn stalling(first: impl Into<Bytes>) -> Self {
        Self {
            frames: [hyper::body::Frame::data(first.into())].into(),
            then_stall: true,
        }
    }

    /// `data`, then `trailers`, then the end.
    fn trailed(data: &'static [u8], trailers: HeaderMap) -> Self {
        Self {
            frames: [
                hyper::body::Frame::data(Bytes::from_static(data)),
                hyper::body::Frame::trailers(trailers),
            ]
            .into(),
            then_stall: false,
        }
    }

    fn chunked(chunks: Vec<Bytes>) -> Self {
        Self {
            frames: chunks.into_iter().map(hyper::body::Frame::data).collect(),
            then_stall: false,
        }
    }
}

impl hyper::body::Body for Frames {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        match self.frames.pop_front() {
            Some(frame) => std::task::Poll::Ready(Some(Ok(frame))),
            None if self.then_stall => std::task::Poll::Pending,
            None => std::task::Poll::Ready(None),
        }
    }
}

/// Headers announcing `body` in full, and only its first half sent.
fn stalled(body: &[u8]) -> Reply {
    Response::builder()
        .status(200)
        .header("content-length", body.len())
        .body(Either::Right(Frames::stalling(Bytes::copy_from_slice(
            &body[..body.len() / 2],
        ))))
        .unwrap()
}

fn redirect() -> Reply {
    let mut response = reply(307, "moved");
    response.headers_mut().insert(
        axum::http::header::LOCATION,
        HeaderValue::from_static("https://example.invalid/new"),
    );
    response
}

async fn chat_reply(chat: Chat) -> Option<Reply> {
    match chat {
        Chat::Unauthorized => return Some(reply(401, "{\"error\":\"unauthorized\"}")),
        Chat::Redirect => return Some(redirect()),
        Chat::Dropped => return None,
        Chat::Unavailable => return Some(reply(503, "unavailable")),
        Chat::Slow => tokio::time::sleep(Duration::from_millis(300)).await,
        Chat::FirstEventOnly => {
            let response = Response::builder()
                .status(200)
                .header("content-type", "text/event-stream")
                .body(Either::Right(Frames::stalling(Bytes::from_static(
                    FIRST_EVENT,
                ))));
            return Some(response.unwrap());
        }
        Chat::Trailed => {
            let mut trailers = HeaderMap::new();
            trailers.insert("x-kubetee-attestation-quote", HeaderValue::from_static("q"));
            trailers.insert("x-litellm-key-spend", HeaderValue::from_static("0.14"));
            trailers.insert("x-request-cost", HeaderValue::from_static("kept"));
            let response = Response::builder()
                .status(200)
                .header("content-type", "text/event-stream")
                .header(
                    "trailer",
                    "x-kubetee-attestation-quote, x-litellm-key-spend, x-request-cost",
                )
                .body(Either::Right(Frames::trailed(FIRST_EVENT, trailers)));
            return Some(response.unwrap());
        }
        Chat::Served
        | Chat::RangedCatalog
        | Chat::EncodedCatalog
        | Chat::ModelList(..)
        | Chat::StalledModelList
        | Chat::LargeMediaContent => {}
    }
    let response = Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .header("x-litellm-model-group", "served")
        .header("x-litellm-key-spend", "0.1405700124280008")
        .header("x-kubetee-backend", "served")
        .header("x-request-id", "served");
    Some(
        response
            .body(Either::Left(Full::new(Bytes::from_static(SSE.as_bytes()))))
            .unwrap(),
    )
}

// Only the range metadata distinguishes these responses from a valid 200.
fn ranged_reply(body: impl Into<Bytes>) -> Reply {
    let body = body.into();
    let range = format!("bytes 0-{}/{}", body.len() - 1, body.len() + 1);
    let mut response = reply(200, body);
    response
        .headers_mut()
        .insert("content-range", range.parse().unwrap());
    response
}

#[tokio::test]
async fn ranged_evidence_cannot_authorize_a_request() {
    let (verifier, upstream) = serve(Evidence::Ranged, Chat::Served, limits()).await;
    let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
    assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        counts(&upstream),
        (ATTESTATION_ATTEMPTS, ATTESTATION_ATTEMPTS, 0)
    );
    assert_eq!(verifier.idle_connections(), 0);
}

#[tokio::test]
async fn ranged_catalog_cannot_become_a_successful_empty_list() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::RangedCatalog, limits()).await;
    let error = verifier.models(models_request()).await.unwrap_err();
    assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
    assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 1);
    assert_eq!(verifier.idle_connections(), 0);
}

#[test]
fn parsed_responses_accept_only_an_absent_or_single_identity_coding() {
    let mut headers = HeaderMap::new();
    assert!(complete_response(StatusCode::OK, &headers));
    headers.insert("content-encoding", HeaderValue::from_static("Identity"));
    assert!(complete_response(StatusCode::OK, &headers));
    headers.append("content-encoding", HeaderValue::from_static("gzip"));
    assert!(!complete_response(StatusCode::OK, &headers));
    for coding in ["", "identity, gzip", "br"] {
        headers.insert("content-encoding", HeaderValue::from_static(coding));
        assert!(!complete_response(StatusCode::OK, &headers));
    }
}

// A plain JSON body with a compression label cannot be consumed as served.
fn mislabeled_reply(body: impl Into<Bytes>) -> Reply {
    let mut response = reply(200, body);
    response
        .headers_mut()
        .insert("content-encoding", HeaderValue::from_static("gzip"));
    response
}

#[tokio::test]
async fn mislabeled_evidence_cannot_authorize_chat() {
    let (verifier, upstream) = serve(Evidence::Encoded, Chat::Served, limits()).await;
    let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
    assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        counts(&upstream),
        (ATTESTATION_ATTEMPTS, ATTESTATION_ATTEMPTS, 0)
    );
    assert_eq!(verifier.idle_connections(), 0);
}

#[tokio::test]
async fn mislabeled_catalog_is_refused_instead_of_rewriting_encoded_bytes() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::EncodedCatalog, limits()).await;
    let error = verifier.models(models_request()).await.unwrap_err();
    assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
    assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 1);
    assert_eq!(verifier.idle_connections(), 0);
}

async fn handle(
    upstream: Arc<Upstream>,
    request: Request<Incoming>,
) -> Result<Reply, std::io::Error> {
    let path = request.uri().path().to_owned();
    if path == "/v1/attestation" {
        upstream.attestations.fetch_add(1, Ordering::SeqCst);
        let (parts, body) = request.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        let query = parts.uri.query().unwrap_or_default().to_owned();
        upstream
            .attestation_requests
            .lock()
            .unwrap()
            .push((query, parts.headers, body.len()));
        return Ok(match upstream.evidence {
            Evidence::Unavailable => reply(502, "{\"error\":\"attestation agent unavailable\"}"),
            Evidence::Encoded => mislabeled_reply(attestation_body(Evidence::Genuine)),
            Evidence::Ranged => ranged_reply(attestation_body(Evidence::Genuine)),
            Evidence::Stalled => stalled(&attestation_body(Evidence::Genuine)),
            evidence => reply(200, attestation_body(evidence)),
        });
    }
    if path == MODELS {
        upstream.model_lists.fetch_add(1, Ordering::SeqCst);
        if matches!(upstream.chat, Chat::Redirect) {
            return Ok(redirect());
        }
        if matches!(upstream.chat, Chat::EncodedCatalog) {
            return Ok(mislabeled_reply(r#"{"data":[]}"#));
        }
        if matches!(upstream.chat, Chat::RangedCatalog) {
            return Ok(ranged_reply(r#"{"data":[]}"#));
        }
        if let Chat::ModelList(status, body) = upstream.chat {
            let mut response = reply(status, body);
            for (name, value) in [
                ("trailer", "x-litellm-key-spend"),
                ("etag", r#""upstream-catalog""#),
                ("content-digest", "sha-256=:AA==:"),
                ("x-request-id", "catalog"),
            ] {
                response
                    .headers_mut()
                    .insert(name, HeaderValue::from_static(value));
            }
            return Ok(response);
        }
        let authorized = request
            .headers()
            .get(AUTHORIZATION)
            .map(HeaderValue::as_bytes)
            == Some(b"Bearer kt".as_slice());
        let list = serde_json::json!({"object": "list", "data": [
            {"id": "moonshotai/kimi-k3.1-pro-tee", "object": "model"},
            {"id": "z-ai/glm-5.3-tee", "object": "model"},
            {"id": "minimaxai/minimax-h3-image-tee", "object": "model"},
            {"id": "black-forest-labs/flux.2-klein-4b", "object": "model"},
            {"id": "minimaxai/minimax-h3-tee", "object": "model"},
        ]});
        return Ok(if matches!(upstream.chat, Chat::StalledModelList) {
            stalled(list.to_string().as_bytes())
        } else if authorized {
            reply(200, list.to_string())
        } else {
            reply(401, "{\"error\":\"no key\"}")
        });
    }
    if path == IMAGE_GENERATIONS || path == VIDEOS || path.starts_with("/v1/videos/") {
        upstream.media_requests.fetch_add(1, Ordering::SeqCst);
        let (parts, body) = request.into_parts();
        upstream
            .media_routes
            .lock()
            .unwrap()
            .push(format!("{} {}", parts.method, parts.uri));
        upstream.media_headers.lock().unwrap().push(parts.headers);
        let body = body.collect().await.unwrap().to_bytes();
        upstream.media_bodies.lock().unwrap().push(body);
        return media_reply(upstream.chat, &path)
            .await
            .ok_or_else(|| std::io::Error::other("media request upstream connection was dropped"));
    }
    upstream.chats.fetch_add(1, Ordering::SeqCst);
    let (parts, body) = request.into_parts();
    upstream.chat_headers.lock().unwrap().push(parts.headers);
    let body = body.collect().await.unwrap().to_bytes();
    upstream.chat_bodies.lock().unwrap().push(body);
    chat_reply(upstream.chat)
        .await
        .ok_or_else(|| std::io::Error::other("dropped"))
}

async fn media_reply(chat: Chat, path: &str) -> Option<Reply> {
    match chat {
        Chat::Unauthorized => return Some(reply(401, "{\"error\":\"unauthorized\"}")),
        Chat::Redirect => return Some(redirect()),
        Chat::Dropped => return None,
        Chat::Unavailable => return Some(reply(503, "unavailable")),
        Chat::Slow => tokio::time::sleep(Duration::from_millis(300)).await,
        Chat::FirstEventOnly => return Some(stalled(b"media-data")),
        Chat::LargeMediaContent if path.ends_with("/content") => {
            let chunks = vec![
                Bytes::from(vec![b'a'; 2 * 1024 * 1024]),
                Bytes::from(vec![b'b'; 1024 * 1024]),
            ];
            return Some(
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "video/mp4")
                    .header("x-litellm-key-spend", "0.42")
                    .body(Either::Right(Frames::chunked(chunks)))
                    .unwrap(),
            );
        }
        Chat::Served
        | Chat::RangedCatalog
        | Chat::EncodedCatalog
        | Chat::ModelList(..)
        | Chat::StalledModelList
        | Chat::Trailed
        | Chat::LargeMediaContent => {}
    }
    Some(
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .header("x-litellm-key-spend", "0.42")
            .body(Either::Left(Full::new(Bytes::from_static(
                br#"{"accepted":true}"#,
            ))))
            .unwrap(),
    )
}

fn limits() -> Limits {
    Limits::default()
}

// The local TLS server cannot hold the recorded supplier's private key.
// Replay the captured leaf and nonce together at the transport boundary.
struct ReplayEndpoint {
    tls: TlsConnector,
    address: SocketAddr,
    evidence: Evidence,
}

#[async_trait]
impl Endpoint for ReplayEndpoint {
    async fn open(&self, attempt: usize) -> Result<(UpstreamConnection, [u8; 32])> {
        let mut connection =
            upstream_proxy::connect(&self.tls, PROVIDER, HOST_NAME, Some(self.address), attempt)
                .await?;
        let (leaf, nonce) = match self.evidence {
            Evidence::ActualTestLeaf => return Ok((connection, snp_nonce())),
            Evidence::Tdx => (CUSTODY_LEAF, fixture_nonce()),
            Evidence::SnpPreCustody => (SNP_PRE_CUSTODY_LEAF, snp_pre_custody_nonce()),
            _ => (SNP_CAPTURE_LEAF, snp_nonce()),
        };
        connection.leaf = CertificateDer::from(leaf);
        Ok((connection, nonce))
    }
}

async fn serve(evidence: Evidence, chat: Chat, limits: Limits) -> (KubeteeVerifier, Arc<Upstream>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let upstream = Arc::new(Upstream {
        evidence,
        chat,
        accepts: AtomicUsize::new(0),
        attestations: AtomicUsize::new(0),
        chats: AtomicUsize::new(0),
        media_requests: AtomicUsize::new(0),
        model_lists: AtomicUsize::new(0),
        handshakes: Mutex::new(Vec::new()),
        chat_headers: Mutex::new(Vec::new()),
        chat_bodies: Mutex::new(Vec::new()),
        media_routes: Mutex::new(Vec::new()),
        media_headers: Mutex::new(Vec::new()),
        media_bodies: Mutex::new(Vec::new()),
        attestation_requests: Mutex::new(Vec::new()),
    });
    let mut config =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(TEST_LEAF.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY.to_vec())),
            )
            .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = Arc::clone(&upstream);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            state.accepts.fetch_add(1, Ordering::SeqCst);
            let (acceptor, state) = (acceptor.clone(), Arc::clone(&state));
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                if let Some(kind) = tls.get_ref().1.handshake_kind() {
                    state.handshakes.lock().unwrap().push(kind);
                }
                let service = service_fn(move |request| {
                    let reply = handle(Arc::clone(&state), request);
                    async move { reply.await.map(with_supplier_headers) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(TEST_ROOT.to_vec())).unwrap();
    let endpoint = ReplayEndpoint {
        tls: tls_connector(roots),
        address,
        evidence,
    };
    let clock = snp_capture_clock();
    let references = reference::ReferenceCache::from_signed_snapshot_for_test_with_approved(
        SNP_CAPTURE_REFERENCE,
        &reference::pinned_verifying_key().unwrap(),
        Arc::clone(&clock),
        captured_release_approvals(),
    )
    .await
    .unwrap();
    let verifier = KubeteeVerifier::from_parts(
        Arc::new(endpoint),
        limits,
        references,
        Arc::new(RecordedCrl),
        clock,
    );
    (verifier, upstream)
}

#[derive(Clone, Copy)]
enum SnpReference {
    Healthy,
    MissingCrl,
    Nonmember,
    Revoked,
    Missing,
}

struct OfflineCrl;

#[async_trait]
impl snp_collateral::IntermediateCrlFetch for OfflineCrl {
    async fn fetch(
        &self,
        _generation: snp_platform::Generation,
    ) -> Result<snp_collateral::RetrievedCrl> {
        anyhow::bail!("no genuine AMD CRL was available for this test")
    }
}

/// An instant shortly after the SNP captures were recorded, inside the
/// validity of their certificates, keysets, release document and CRL.
fn snp_capture_clock() -> Clock {
    Arc::new(|| "2026-12-08T11:00:00Z".parse().unwrap())
}

/// The AMD KDS answer for the capture's processor generation, as recorded.
struct RecordedCrl;

#[async_trait]
impl snp_collateral::IntermediateCrlFetch for RecordedCrl {
    async fn fetch(
        &self,
        generation: snp_platform::Generation,
    ) -> Result<snp_collateral::RetrievedCrl> {
        Ok(snp_collateral::retrieved_for_test(
            generation,
            AMD_GENOA_CRL,
        ))
    }
}

struct AdvancingCrl {
    clock_seconds: Arc<AtomicI64>,
    next_time: i64,
}

#[async_trait]
impl snp_collateral::IntermediateCrlFetch for AdvancingCrl {
    async fn fetch(
        &self,
        generation: snp_platform::Generation,
    ) -> Result<snp_collateral::RetrievedCrl> {
        let response = snp_collateral::retrieved_for_test(generation, AMD_GENOA_CRL);
        self.clock_seconds.store(self.next_time, Ordering::SeqCst);
        Ok(response)
    }
}

fn nonce_of(capture: &[u8]) -> [u8; 32] {
    let packet: Value = serde_json::from_slice(capture).unwrap();
    hex::decode(packet["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn snp_nonce() -> [u8; 32] {
    nonce_of(SNP_CAPTURE)
}

fn snp_pre_custody_nonce() -> [u8; 32] {
    nonce_of(SNP_PRE_CUSTODY_CAPTURE)
}

fn captured_snp_report() -> evidence_snp::SnpMeasurements {
    let packet: Value = serde_json::from_slice(SNP_CAPTURE).unwrap();
    evidence_snp::verify_snp(
        &evidence_snp::parse_snp(&packet["evidence"]["snp"]).unwrap(),
        packet["evidence"]["quote_report_data"].as_str().unwrap(),
        snp_capture_clock()(),
    )
    .unwrap()
}

async fn serve_snp(policy: SnpReference, evidence: Evidence) -> (KubeteeVerifier, Arc<Upstream>) {
    let (mut verifier, upstream) = serve(evidence, Chat::Served, limits()).await;
    if matches!(policy, SnpReference::MissingCrl) {
        verifier.crls = Arc::new(OfflineCrl);
    } else if matches!(policy, SnpReference::Missing) {
        verifier.references = reference::ReferenceCache::offline(snp_capture_clock()).unwrap();
    } else {
        let mut document: Value = serde_json::from_slice(SNP_CAPTURE_REFERENCE).unwrap();
        document.as_object_mut().unwrap().remove("signature");
        if matches!(policy, SnpReference::Nonmember) {
            document["release_measurements"][0]["measurement"] = "11".repeat(48).into();
            document["release_measurements"]
                .as_array_mut()
                .unwrap()
                .truncate(1);
        }
        if matches!(policy, SnpReference::Revoked) {
            let report = captured_snp_report();
            let chip = hex::encode(report.chip_id);
            document["attestation"]["machine_identity"]["active"]
                .as_array_mut()
                .unwrap()
                .retain(|entry| entry["chip_id"].as_str() != Some(chip.as_str()));
            document["attestation"]["machine_identity"]["revoked"] = serde_json::json!([
                {"type": "amd-sev-snp-chip-id", "chip_id": chip}
            ]);
        }
        // A different synthetic key re-signs only these synthetic snapshots;
        // the genuine website fixture on disk is not altered.
        let (snapshot, key) = reference::synthetic_signed_snapshot_for_test(document).unwrap();
        verifier.references =
            reference::ReferenceCache::from_signed_snapshot_for_test_with_approved(
                &snapshot,
                &key,
                snp_capture_clock(),
                captured_release_approvals(),
            )
            .await
            .unwrap();
    }
    (verifier, upstream)
}

fn models_request() -> Request<Body> {
    media_request(Method::GET, MODELS, None, None, Body::empty())
}

fn chat(selector: &str) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(CHAT_COMPLETIONS)
        .header(SELECTOR_HEADER, selector)
        .header("content-type", "application/json")
        .header(AUTHORIZATION, "Bearer kt")
        .header("x-buyer-sentinel", "buyer")
        .body(Body::from(
            serde_json::json!({"model": selector, "stream": true}).to_string(),
        ))
        .unwrap()
}

fn media_request(
    method: Method,
    path: &str,
    selector: Option<&str>,
    content_type: Option<&str>,
    body: Body,
) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(AUTHORIZATION, "Bearer kt");
    if let Some(selector) = selector {
        request = request.header(SELECTOR_HEADER, selector);
    }
    if let Some(content_type) = content_type {
        request = request.header(CONTENT_TYPE, content_type);
    }
    request.body(body).unwrap()
}

fn image_request(body: &str, selector: Option<&str>) -> Request<Body> {
    media_request(
        Method::POST,
        IMAGE_GENERATIONS,
        selector,
        Some("application/json"),
        Body::from(body.to_owned()),
    )
}

fn video_create_request(body: &str, selector: Option<&str>) -> Request<Body> {
    media_request(
        Method::POST,
        VIDEOS,
        selector,
        Some("multipart/form-data; boundary=gm-test-boundary"),
        Body::from(body.to_owned()),
    )
}

fn video_multipart_body(models: &[&str]) -> String {
    let mut body = String::new();
    for model in models {
        body.push_str(
            "--gm-test-boundary\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\n",
        );
        body.push_str(model);
        body.push_str("\r\n");
    }
    body.push_str(
        "--gm-test-boundary\r\nContent-Disposition: form-data; name=\"prompt\"\r\n\r\na red apple on a white table\r\n--gm-test-boundary--\r\n",
    );
    body
}

fn video_read_request(method: Method, path: &str, selector: Option<&str>) -> Request<Body> {
    media_request(method, path, selector, None, Body::empty())
}

async fn assert_local_bad_request(verifier: &KubeteeVerifier, request: Request<Body>) {
    let error = verifier.forward(request).await.unwrap_err();
    let response = error_response(&error);
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{error:#}");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&body).contains("KubeTEE"),
        "{}",
        String::from_utf8_lossy(&body)
    );
}

fn chat_with_session(selector: &str, ids: &[&str], supplier_id: Option<&str>) -> Request<Body> {
    let mut request = chat(selector);
    for id in ids {
        request.headers_mut().append(
            "x-gm-session-id",
            HeaderValue::from_bytes(id.as_bytes()).unwrap(),
        );
    }
    if let Some(id) = supplier_id {
        request.headers_mut().insert(
            "x-litellm-session-id",
            HeaderValue::from_bytes(id.as_bytes()).unwrap(),
        );
    }
    request
}

/// Send one chat and read its body to the end, as Envoy does.
async fn round_trip(verifier: &KubeteeVerifier, selector: &str) -> (StatusCode, Bytes) {
    let response = verifier.forward(chat(selector)).await.unwrap();
    let status = response.status();
    (
        status,
        response.into_body().collect().await.unwrap().to_bytes(),
    )
}

#[tokio::test]
async fn gateway_refuses_a_tls_1_2_only_peer() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(TEST_ROOT)).unwrap();
    let connector = tls_connector(roots);
    let server = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(TEST_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY.to_vec())),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (connected, accepted) = tokio::join!(
        connector.connect(
            rustls::pki_types::ServerName::try_from(HOST_NAME).unwrap(),
            client
        ),
        acceptor.accept(server),
    );
    let error = connected.unwrap_err();
    assert!(error.to_string().contains("ProtocolVersion"), "{error}");
    assert!(accepted.is_err());
}

#[tokio::test]
async fn separate_kubetee_connections_use_full_tls_handshakes() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    for _ in 0..2 {
        let (connection, _) = verifier.connect_and_attest().await.unwrap();
        connection.driver.abort();
    }
    assert_eq!(
        *upstream.handshakes.lock().unwrap(),
        [rustls::HandshakeKind::Full, rustls::HandshakeKind::Full]
    );
}

#[tokio::test]
async fn cancelling_attestation_aborts_a_stalled_connection_driver() {
    let (verifier, _) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    // Keep the HTTP dispatcher alive but stalled, so dropping the sender
    // alone cannot finish the driver.
    let (io, mut peer) = tokio::io::duplex(1024);
    let (sender, dispatcher) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io))
            .await
            .unwrap();
    let driver = tokio::spawn(async move {
        let _dispatcher = dispatcher;
        std::future::pending().await
    });
    let upstream = UpstreamConnection {
        sender,
        driver,
        leaf: CertificateDer::from(TEST_LEAF),
        peer: "127.0.0.1:443".parse().unwrap(),
    };
    let slot = Arc::clone(&verifier.appraisal_slots)
        .try_acquire_owned()
        .unwrap();
    let mut pending = Box::pin(verifier.attest_connection(upstream, snp_nonce(), Arc::new(slot)));
    assert!(futures_util::poll!(&mut pending).is_pending());
    drop(pending);
    assert_eq!(
        timeout(Duration::from_secs(1), peer.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0,
        "cancelled attestation must close the transport"
    );
}

#[tokio::test]
async fn evidence_work_runs_off_the_reactor_and_keeps_its_slot_on_cancellation() {
    check_appraisal_worker(false).await;
}

#[tokio::test]
async fn crl_work_runs_off_the_reactor_and_keeps_its_slot_on_cancellation() {
    check_appraisal_worker(true).await;
}

async fn check_appraisal_worker(after_crl_fetch: bool) {
    // Pause on the first clock read in the selected phase. AdvancingCrl
    // marks the fetch boundary without changing the fixture time.
    let (mut verifier, _) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let fetched = Arc::new(AtomicI64::new(0));
    verifier.crls = Arc::new(AdvancingCrl {
        clock_seconds: Arc::clone(&fetched),
        next_time: 1,
    });
    let reactor = std::thread::current().id();
    let (started, observed) = tokio::sync::oneshot::channel();
    let (release, pause) = tokio::sync::oneshot::channel();
    let gate = Mutex::new(Some((started, pause)));
    let now = snp_capture_clock()();
    verifier.clock = Arc::new(move || {
        if after_crl_fetch && fetched.load(Ordering::SeqCst) == 0 {
            return now;
        }
        if let Some((started, pause)) = gate.lock().unwrap().take() {
            let worker = std::thread::current().id();
            started.send(worker).unwrap();
            if worker != reactor {
                let _ = pause.blocking_recv();
            }
        }
        now
    });
    let slots = Arc::clone(&verifier.appraisal_slots);
    let task = tokio::spawn(async move { verifier.preflight().await });
    let worker = timeout(Duration::from_secs(5), observed)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(worker, reactor, "appraisal work blocked the async worker");
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(slots.available_permits(), MAX_CONCURRENT_APPRAISALS - 1);
    release.send(()).unwrap();
    let all = u32::try_from(MAX_CONCURRENT_APPRAISALS).unwrap();
    let _slots = timeout(Duration::from_secs(5), slots.acquire_many(all))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn new_attestations_respect_the_concurrency_limit() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let held_slots = (0..MAX_CONCURRENT_APPRAISALS)
        .map(|_| {
            Arc::clone(&verifier.appraisal_slots)
                .try_acquire_owned()
                .unwrap()
        })
        .collect::<Vec<_>>();

    let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("concurrent attestation limit"),
        "{error:#}"
    );
    assert_eq!(
        error_response(&error).status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(counts(&upstream), (0, 0, 0));
    drop(held_slots);
    assert_eq!(round_trip(&verifier, TARGETS[0]).await.0, StatusCode::OK);
    assert_eq!(counts(&upstream), (1, 1, 1));
}

fn counts(upstream: &Upstream) -> (usize, usize, usize) {
    (
        upstream.accepts.load(Ordering::SeqCst),
        upstream.attestations.load(Ordering::SeqCst),
        upstream.chats.load(Ordering::SeqCst),
    )
}

#[tokio::test]
async fn a_chat_streams_through_unchanged_without_supplier_headers() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let response = verifier.forward(chat(TARGETS[0])).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_supplier_headers(response.headers());
    assert_eq!(response.headers()["x-request-id"], "served");
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, SSE.as_bytes());
    assert_eq!(
        counts(&upstream),
        (1, 1, 1),
        "one connection, one quote, one chat"
    );
    let (query, _, _) = upstream.attestation_requests.lock().unwrap().remove(0);
    assert_eq!(query, format!("nonce={}", hex::encode(snp_nonce())));
    let sent = upstream.chat_headers.lock().unwrap().remove(0);
    assert!(sent
        .keys()
        .all(|name| !name.as_str().starts_with("x-kubetee-")));
    assert!(!sent.contains_key(SELECTOR_HEADER));
}

#[tokio::test]
async fn chat_session_ids_are_validated_and_supplier_values_are_untrusted() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let valid_id = "0123456789abcdef".repeat(4);
    let too_short = "a".repeat(63);
    let too_long = "a".repeat(65);
    let uppercase = "a".repeat(63) + "A";
    let non_hex = "g".repeat(64);
    let cases: Vec<(Vec<&str>, Option<&str>)> = vec![
        (vec![valid_id.as_str()], Some("spoofed-01")),
        (vec![], Some("forged-01")),
        (vec![too_short.as_str()], None),
        (vec![too_long.as_str()], None),
        (vec![uppercase.as_str()], None),
        (vec![non_hex.as_str()], None),
        (vec![valid_id.as_str(), valid_id.as_str()], None),
    ];

    for (ids, supplier_id) in cases {
        let response = verifier
            .forward(chat_with_session(TARGETS[0], &ids, supplier_id))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.into_body().collect().await.unwrap();
    }

    let sent = upstream.chat_headers.lock().unwrap();
    assert_eq!(sent.len(), 7);
    assert_eq!(sent[0]["x-litellm-session-id"], valid_id.as_str());
    assert!(sent[1..]
        .iter()
        .all(|headers| !headers.contains_key("x-litellm-session-id")));
    assert!(sent
        .iter()
        .all(|headers| !headers.contains_key("x-gm-session-id")));
    assert_eq!(counts(&upstream).2, 7, "invalid IDs still reach upstream");
}

#[tokio::test]
async fn retiring_an_expired_connection_attests_again_before_chat_or_models() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let mut connection = verifier.checkout().await.unwrap();
    let keyset_expiry: DateTime<Utc> = serde_json::from_slice::<Value>(SNP_CAPTURE).unwrap()
        ["keyset"]["not_after"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(connection
        .expires_at
        .is_some_and(|expires| expires <= keyset_expiry));
    connection.expires_at = Some((verifier.clock)());
    verifier.pool.give_back(connection);
    assert_eq!(verifier.idle_connections(), 0);
    assert_eq!(round_trip(&verifier, TARGETS[0]).await.1, SSE.as_bytes());
    assert_eq!(counts(&upstream), (2, 2, 1));

    let mut connection = verifier.pool.take().unwrap();
    connection.expires_at = Some((verifier.clock)());
    verifier.pool.give_back(connection);
    let request = Request::builder()
        .uri(MODELS)
        .header(AUTHORIZATION, "Bearer kt")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        verifier.models(request).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(counts(&upstream), (3, 3, 1));
    assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_snp_fixture_pool_uses_the_capture_clock() {
    let (verifier, _) = serve_admitted_snp().await;
    let (mut pooled, attestation) = verifier.connect_and_attest().await.unwrap();
    let now = attestation.replay.verified_at;
    pooled.expires_at = Some(now + chrono::Duration::nanoseconds(1));
    assert!(verifier.pool.usable(&pooled));
    verifier.pool.give_back(pooled);
    let mut reused = verifier.pool.take().unwrap();
    reused.expires_at = Some(now);
    assert!(!verifier.pool.usable(&reused));
    verifier.pool.give_back(reused);
    assert_eq!(verifier.idle_connections(), 0);
}

#[tokio::test]
async fn pooled_snp_expiry_uses_the_earlier_crl_deadline() {
    let (verifier, _) = serve_admitted_snp().await;
    let (pooled, attestation) = verifier.connect_and_attest().await.unwrap();
    let crl_deadline = attestation.replay.crl.next_update;
    assert!(crl_deadline < attestation.keyset_not_after);
    let certificate_deadline = attestation.measurements.intermediate.not_after;
    assert!(crl_deadline < certificate_deadline);
    let expected_deadline = attestation
        .keyset_not_after
        .min(certificate_deadline)
        .min(crl_deadline);
    assert_eq!(attestation.expires_at, expected_deadline);

    assert_eq!(pooled.expires_at, Some(expected_deadline));
}

#[test]
fn snp_admission_deadline_is_the_earliest_validity_bound() {
    let verified_at: DateTime<Utc> = "2026-12-08T11:00:00Z".parse().unwrap();
    let later = |seconds| verified_at + chrono::Duration::seconds(seconds);
    for (keyset, certificate, crl, expected) in [
        (later(10), later(20), later(30), later(10)),
        (later(20), later(10), later(30), later(10)),
        (later(20), later(30), later(10), later(10)),
    ] {
        assert_eq!(
            snp_admission_deadline(keyset, certificate, crl, verified_at).unwrap(),
            expected
        );
    }
    for (keyset, certificate, crl) in [
        (later(20), verified_at, later(30)),
        (later(20), later(30), verified_at),
    ] {
        assert!(snp_admission_deadline(keyset, certificate, crl, verified_at).is_err());
    }
}

#[tokio::test]
async fn snp_preflight_checks_the_release_deadline_after_the_crl_fetch() {
    let (mut verifier, _) = serve_admitted_snp_with_updates().await;
    let deadline = "2026-12-08T12:00:00Z";
    let document = next_capture_reference(|doc, _, _| doc["not_after"] = deadline.into());
    verifier
        .references
        .publish_for_test(&document)
        .await
        .unwrap();
    let clock_seconds = Arc::new(AtomicI64::new(snp_capture_clock()().timestamp()));
    let clock_state = Arc::clone(&clock_seconds);
    verifier.clock =
        Arc::new(move || DateTime::from_timestamp(clock_state.load(Ordering::SeqCst), 0).unwrap());
    verifier.crls = Arc::new(AdvancingCrl {
        clock_seconds,
        next_time: deadline.parse::<DateTime<Utc>>().unwrap().timestamp(),
    });
    let result = verifier.preflight().await;
    assert!(
        result.is_err(),
        "preflight accepted an expired release document"
    );
    let error = result.unwrap_err();
    assert!(
        format!("{error:#}").contains("measurement document is expired"),
        "{error:#}"
    );
}

#[tokio::test]
async fn snp_receipt_uses_the_time_after_the_crl_fetch() {
    let (mut verifier, _) = serve_admitted_snp().await;
    let initial: DateTime<Utc> = "2026-12-08T11:00:00Z".parse().unwrap();
    let final_time: DateTime<Utc> = "2026-12-08T12:00:00Z".parse().unwrap();
    let clock_seconds = Arc::new(AtomicI64::new(initial.timestamp()));
    let clock_state = Arc::clone(&clock_seconds);
    verifier.clock =
        Arc::new(move || DateTime::from_timestamp(clock_state.load(Ordering::SeqCst), 0).unwrap());
    verifier.crls = Arc::new(AdvancingCrl {
        clock_seconds,
        next_time: final_time.timestamp(),
    });

    let attestation = verifier.preflight().await.unwrap();
    assert_eq!(attestation.replay.verified_at, final_time);
}

#[tokio::test]
async fn an_attested_connection_is_reused_without_attesting_again() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    for _ in 0..3 {
        assert_eq!(round_trip(&verifier, TARGETS[0]).await.1, SSE.as_bytes());
    }
    assert_eq!(counts(&upstream), (1, 1, 3));
    assert_eq!(verifier.idle_connections(), 1);
}

#[tokio::test]
async fn a_connection_returns_once_its_body_reports_its_end() {
    let (verifier, _) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let response = verifier.forward(chat(TARGETS[0])).await.unwrap();
    let mut body = response.into_body();
    while !hyper::body::Body::is_end_stream(&body) {
        body.frame().await.unwrap().unwrap();
    }
    drop(body);
    assert_eq!(verifier.idle_connections(), 1);
}

#[tokio::test]
async fn a_body_dropped_early_retires_its_connection() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    drop(verifier.forward(chat(TARGETS[0])).await.unwrap());
    assert_eq!(verifier.idle_connections(), 0);
    round_trip(&verifier, TARGETS[0]).await;
    assert_eq!(counts(&upstream), (2, 2, 2));
}

#[tokio::test]
async fn a_connection_that_expires_while_idle_is_not_reused() {
    // Age is counted from the start of attestation, so the budget must cover
    // an attestation on a loaded machine. Backdate the pooled connection to
    // the edge of a generous budget rather than racing a tight one.
    let max_age = Duration::from_secs(30);
    let remaining = Duration::from_millis(300);
    let aged = Limits {
        max_age,
        ..Limits::default()
    };
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, aged).await;
    round_trip(&verifier, TARGETS[0]).await;
    let backdate = max_age.checked_sub(remaining).unwrap();
    let mut connection = verifier.pool.take().unwrap();
    connection.attested_at = Instant::now().checked_sub(backdate).unwrap();
    verifier.pool.give_back(connection);
    assert_eq!(verifier.idle_connections(), 1, "pooled while fresh");
    tokio::time::sleep(remaining + Duration::from_millis(100)).await;
    round_trip(&verifier, TARGETS[0]).await;
    assert_eq!(counts(&upstream), (2, 2, 2));
}

#[tokio::test]
async fn a_connection_is_renewed_after_its_request_limit() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    for _ in 0..100 {
        round_trip(&verifier, TARGETS[0]).await;
    }
    assert_eq!(counts(&upstream), (1, 1, 100));
    assert_eq!(verifier.idle_connections(), 0);
    round_trip(&verifier, TARGETS[0]).await;
    assert_eq!(counts(&upstream), (2, 2, 101));
}

#[tokio::test]
async fn the_idle_pool_is_capped() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Slow, limits()).await;
    // This test exercises the idle-pool cap independently from the production
    // appraisal concurrency bound.
    let verifier = KubeteeVerifier {
        appraisal_slots: Arc::new(Semaphore::new(pool::MAX_IDLE + 2)),
        ..verifier
    };
    let verifier = Arc::new(verifier);
    let burst = |verifier: Arc<KubeteeVerifier>| async move {
        let requests = (0..pool::MAX_IDLE + 2).map(|_| {
            let verifier = Arc::clone(&verifier);
            tokio::spawn(async move { round_trip(&verifier, TARGETS[0]).await })
        });
        for request in requests.collect::<Vec<_>>() {
            assert_eq!(request.await.unwrap().0, StatusCode::OK);
        }
    };
    burst(Arc::clone(&verifier)).await;
    assert_eq!(upstream.accepts.load(Ordering::SeqCst), pool::MAX_IDLE + 2);
    assert_eq!(verifier.idle_connections(), pool::MAX_IDLE);
    burst(Arc::clone(&verifier)).await;
    assert_eq!(
        upstream.accepts.load(Ordering::SeqCst),
        pool::MAX_IDLE + 4,
        "the second burst reuses every pooled connection"
    );
    assert_eq!(verifier.idle_connections(), pool::MAX_IDLE);
}

#[tokio::test]
async fn off_list_requests_are_refused_before_any_connection() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let mut wrong_path = chat(TARGETS[0]);
    *wrong_path.uri_mut() = Uri::from_static("/v1/completions");
    let mut wrong_method = chat(TARGETS[0]);
    *wrong_method.method_mut() = Method::GET;
    let mut no_selector = chat(TARGETS[0]);
    no_selector.headers_mut().remove(SELECTOR_HEADER);
    let mut two_selectors = chat(TARGETS[0]);
    two_selectors
        .headers_mut()
        .append(SELECTOR_HEADER, HeaderValue::from_static(TARGETS[0]));
    let mut other_body_model = chat(TARGETS[0]);
    *other_body_model.body_mut() = Body::from(r#"{"model":"minimaxai/minimax-h3-tee"}"#);
    let mut no_body_model = chat(TARGETS[0]);
    *no_body_model.body_mut() = Body::from(r#"{"messages":[]}"#);
    let mut not_json = chat(TARGETS[0]);
    *not_json.body_mut() = Body::from("model=moonshotai/kimi-k3.1-pro-tee");
    for request in [
        other_body_model,
        no_body_model,
        not_json,
        chat("minimaxai/minimax-h3-tee"),
        chat("minimaxai/minimax-h3-image-tee"),
        chat("black-forest-labs/flux.2-klein-4b"),
        chat("xiaomi/mimo-v2.6-pro-tee"),
        chat("z-ai/glm-5.3-tee"),
        wrong_path,
        wrong_method,
        no_selector,
        two_selectors,
    ] {
        assert!(verifier.forward(request).await.is_err());
    }
    tokio::task::yield_now().await;
    assert_eq!(counts(&upstream), (0, 0, 0));
}

#[tokio::test]
async fn verified_image_and_video_routes_forward_the_validated_body_once() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let image_body = serde_json::json!({
        "model": IMAGE_MODELS[0],
        "prompt": "a red apple on a white table",
        "n": 1,
        "size": "1024x640",
        "response_format": "b64_json",
    })
    .to_string();
    let mut image = image_request(&image_body, Some(IMAGE_MODELS[0]));
    image.headers_mut().insert(
        SESSION_ID_HEADER,
        HeaderValue::from_static(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
    );
    let response = verifier.forward(image).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_supplier_headers(response.headers());
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        br#"{"accepted":true}"#.as_slice()
    );

    let video_body = video_multipart_body(&[VIDEO_MODELS[0]]);
    for request in [
        video_create_request(&video_body, Some(VIDEO_MODELS[0])),
        video_read_request(
            Method::GET,
            "/v1/videos/video_abc-123",
            Some(VIDEO_MODELS[0]),
        ),
        video_read_request(
            Method::GET,
            "/v1/videos/video_abc-123/content",
            Some(VIDEO_MODELS[0]),
        ),
    ] {
        let response = verifier.forward(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_supplier_headers(response.headers());
        response.into_body().collect().await.unwrap();
    }

    assert_eq!(upstream.media_requests.load(Ordering::SeqCst), 4);
    assert_eq!(counts(&upstream), (1, 1, 0));
    assert_eq!(
        *upstream.media_routes.lock().unwrap(),
        [
            "POST /v1/images/generations",
            "POST /v1/videos",
            "GET /v1/videos/video_abc-123",
            "GET /v1/videos/video_abc-123/content",
        ]
    );
    let bodies = upstream.media_bodies.lock().unwrap();
    assert_eq!(bodies[0], image_body.as_bytes());
    assert_eq!(bodies[1], video_body.as_bytes());
    assert!(bodies[2].is_empty());
    assert!(bodies[3].is_empty());
    let headers = upstream.media_headers.lock().unwrap();
    assert_eq!(headers[0][AUTHORIZATION], "Bearer kt");
    assert_eq!(headers[0][CONTENT_TYPE], "application/json");
    assert_eq!(
        headers[1][CONTENT_TYPE],
        "multipart/form-data; boundary=gm-test-boundary"
    );
    assert!(headers
        .iter()
        .all(|headers| !headers.contains_key(SELECTOR_HEADER)));
    assert!(headers
        .iter()
        .all(|headers| !headers.contains_key(SESSION_ID_HEADER)
            && !headers.contains_key(LITELLM_SESSION_ID_HEADER)));
}

#[tokio::test]
async fn every_media_route_streams_before_the_upstream_finishes() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::FirstEventOnly, limits()).await;
    let image = serde_json::json!({"model": IMAGE_MODELS[0]}).to_string();
    let video = video_multipart_body(&VIDEO_MODELS);
    for request in [
        image_request(&image, Some(IMAGE_MODELS[0])),
        video_create_request(&video, Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/job", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/job/content", Some(VIDEO_MODELS[0])),
    ] {
        timeout(Duration::from_secs(10), async {
            let mut body = verifier.forward(request).await.unwrap().into_body();
            let expected = b"media";
            let mut received = Vec::new();
            while received.len() < expected.len() {
                let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
                received.extend_from_slice(&data);
            }
            assert_eq!(received, expected);
        })
        .await
        .unwrap();
        assert_eq!(verifier.idle_connections(), 0);
    }
    assert_eq!(upstream.media_requests.load(Ordering::SeqCst), 4);
    assert_eq!(counts(&upstream), (4, 4, 0));
}

#[tokio::test]
async fn video_content_streams_large_frames_without_buffering_them() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::LargeMediaContent, limits()).await;
    let response = verifier
        .forward(video_read_request(
            Method::GET,
            "/v1/videos/video_large/content",
            Some(VIDEO_MODELS[0]),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "video/mp4");
    assert_no_supplier_headers(response.headers());
    let mut body = response.into_body();
    assert!(
        !hyper::body::Body::is_end_stream(&body),
        "the response is still streaming"
    );
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(!first.is_empty());
    assert!(
        first.len() < 3 * 1024 * 1024,
        "the complete video is not buffered"
    );
    assert!(first.iter().all(|byte| *byte == b'a'));
    assert!(
        !hyper::body::Body::is_end_stream(&body),
        "the response continues after the first frame"
    );
    let mut streamed = first.to_vec();
    let mut frames = 1;
    while let Some(frame) = body.frame().await {
        let data = frame.unwrap().into_data().unwrap();
        streamed.extend_from_slice(&data);
        frames += 1;
    }
    assert!(frames > 1, "video content stays split across frames");
    assert_eq!(streamed.len(), 3 * 1024 * 1024);
    assert!(streamed[..2 * 1024 * 1024].iter().all(|byte| *byte == b'a'));
    assert!(streamed[2 * 1024 * 1024..].iter().all(|byte| *byte == b'b'));
    assert_eq!(upstream.media_requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn retrieval_rejects_the_first_body_byte_without_waiting_for_eof() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    for path in [MODELS, "/v1/videos/job", "/v1/videos/job/content"] {
        let request = media_request(
            Method::GET,
            path,
            (path != MODELS).then_some(VIDEO_MODELS[0]),
            None,
            Body::new(Frames::stalling(Bytes::from_static(b"x"))),
        );
        let error = timeout(Duration::from_secs(2), async {
            if path == MODELS {
                verifier.models(request).await
            } else {
                verifier.forward(request).await
            }
        })
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(
            error_response(&error).status(),
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }
    assert_eq!(counts(&upstream), (0, 0, 0));
}

#[tokio::test]
async fn interrupted_media_upload_is_not_reported_as_oversized() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let mut image = image_request("", Some(IMAGE_MODELS[0]));
    *image.body_mut() = Body::from_stream(stream::iter([
        Ok(Bytes::from_static(b"{")),
        Err(std::io::Error::other("upload interrupted")),
    ]));
    assert_local_bad_request(&verifier, image).await;
    assert_eq!(counts(&upstream), (0, 0, 0));
}

#[tokio::test]
async fn stalled_uploads_share_a_budget_and_cancellation_returns_capacity() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let other = verifier.clone();
    let mut uploads = Vec::new();
    // Each pending upload holds the minimum one MiB reservation, even
    // though no attestation slot has been acquired yet.
    for _ in 0..upload::BUDGET_MIB {
        let mut image = image_request("", Some(IMAGE_MODELS[0]));
        *image.body_mut() = Body::new(Frames::stalling(Bytes::from_static(b"{")));
        let mut pending = Box::pin(verifier.forward(image));
        assert!(futures_util::poll!(&mut pending).is_pending());
        uploads.push(pending);
    }
    let error = other.forward(chat(TARGETS[0])).await.unwrap_err();
    assert_eq!(
        error_response(&error).status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(counts(&upstream), (0, 0, 0));
    drop(uploads.pop());
    assert_eq!(round_trip(&other, TARGETS[0]).await.0, StatusCode::OK);
}

#[tokio::test]
async fn growing_uploads_reserve_before_copying_and_release_with_the_last_frame() {
    let budget = Arc::new(Semaphore::new(2));
    let body = || {
        Body::new(Frames::chunked(vec![
            Bytes::from(vec![0; 1024 * 1024]),
            Bytes::from_static(b"x"),
        ]))
    };
    let held = budget.try_acquire().unwrap();
    let error = read_request_body(body(), &budget).await.unwrap_err();
    assert_eq!(
        error_response(&error).status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        budget.available_permits(),
        1,
        "failed growth leaked its first reservation"
    );
    drop(held);

    let data = read_request_body(body(), &budget).await.unwrap();
    let mut outgoing = Body::from(data);
    let frame = outgoing.frame().await.unwrap().unwrap();
    drop(outgoing);
    assert_eq!(
        budget.available_permits(),
        0,
        "queued frame still owns both MiB"
    );
    drop(frame);
    assert_eq!(budget.available_permits(), 2);
}

#[tokio::test]
async fn video_parser_borrows_the_reserved_upload() {
    // A little over one MiB fits exactly in the two upload permits.
    let budget = Arc::new(Semaphore::new(2));
    let parsers = Arc::new(Semaphore::new(1));
    let video =
        video_multipart_body(&VIDEO_MODELS).replace("a red apple", &"x".repeat(1024 * 1024));
    let validate = || {
        validate_request_body(
            video_create_request(&video, Some(VIDEO_MODELS[0])),
            RequestKind::VideoCreate,
            VIDEO_MODELS[0],
            &budget,
            &parsers,
        )
    };
    let held = budget.try_acquire().unwrap();
    let error = validate().await.unwrap_err();
    assert_eq!(
        error_response(&error).status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(budget.available_permits(), 1);
    drop(held);

    let outgoing = validate().await.unwrap();
    assert_eq!(budget.available_permits(), 0);
    drop(outgoing);
    assert_eq!(budget.available_permits(), 2);
}

#[test]
fn large_uploads_wait_for_a_blocking_worker_before_parsing() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        // Occupy the only blocking worker. A ready, single-frame body must
        // remain pending even though reading it doesn't require any I/O.
        let (release, pause) = tokio::sync::oneshot::channel::<()>();
        let worker = tokio::task::spawn_blocking(move || pause.blocking_recv());
        let budget = Arc::new(Semaphore::new(8));
        let prompt = "x".repeat(1024 * 1024);
        let image = serde_json::json!({"model": IMAGE_MODELS[0], "prompt": prompt}).to_string();
        let video = video_multipart_body(&VIDEO_MODELS).replace("a red apple", &prompt);
        let parsers = Arc::new(Semaphore::new(2));
        let mut pending = Vec::new();
        for request in [
            image_request(&image, Some(IMAGE_MODELS[0])),
            video_create_request(&video, Some(VIDEO_MODELS[0])),
        ] {
            let kind = validate_request(&request).unwrap();
            let selector = validate_selector(&request, kind).unwrap();
            let mut validation = Box::pin(validate_request_body(
                request, kind, selector, &budget, &parsers,
            ));
            assert!(
                futures_util::poll!(&mut validation).is_pending(),
                "{kind:?} parsed on the reactor"
            );
            pending.push(validation);
        }
        assert_eq!(budget.available_permits(), 4);
        assert_eq!(parsers.available_permits(), 0);
        release.send(()).unwrap();
        worker.await.unwrap().unwrap();
        for (validation, original) in pending.into_iter().zip([image, video]) {
            let body = validation.await.unwrap().into_body();
            assert_eq!(body.collect().await.unwrap().to_bytes(), original);
        }
        assert_eq!(budget.available_permits(), 8);
        assert_eq!(parsers.available_permits(), 2);
    });
}

#[tokio::test]
async fn fragmented_upload_releases_each_frame_as_it_reads() {
    let chunk = Bytes::from(vec![b'x'; 1024]);
    let fragments = (0..128).map(move |_| {
        assert!(chunk.is_unique(), "previous upload frame still retained");
        Ok::<_, std::io::Error>(chunk.clone())
    });
    let body = Body::from_stream(stream::iter(fragments));
    let data = read_request_body(body, &Arc::new(Semaphore::new(1)))
        .await
        .unwrap();
    assert_eq!(data.len(), 128 * 1024);
    assert!(data.iter().all(|byte| *byte == b'x'));
}

#[tokio::test]
async fn media_request_limits_apply_before_dispatch() {
    let (verifier, upstream) = serve(
        Evidence::Genuine,
        Chat::Served,
        Limits {
            request_read_timeout: Duration::from_millis(300),
            ..limits()
        },
    )
    .await;
    let mut image = image_request("", Some(IMAGE_MODELS[0]));
    let chunk = Bytes::from(vec![0; 64 * 1024]);
    let mut chunks = vec![chunk.clone(); REQUEST_LIMIT / chunk.len()];
    chunks.push(Bytes::from_static(b"x"));
    *image.body_mut() = Body::new(Frames::chunked(chunks));
    let error = verifier.forward(image).await.unwrap_err();
    assert_eq!(
        error_response(&error).status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    let mut video = video_create_request("", Some(VIDEO_MODELS[0]));
    *video.body_mut() = Body::new(Frames::stalling(Bytes::from_static(b"--gm-test-boundary")));
    let error = timeout(Duration::from_secs(5), verifier.forward(video))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error_response(&error).status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(counts(&upstream), (0, 0, 0));
}

#[tokio::test]
async fn multipart_video_checks_the_model_value_and_field_count_independently() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let model = VIDEO_MODELS[0];
    // A different value of the same length exercises equality, independently
    // of the byte limit on the model field.
    let wrong = video_multipart_body(&[&model.to_ascii_uppercase()]);
    assert_local_bad_request(&verifier, video_create_request(&wrong, Some(model))).await;

    let field = "--gm-test-boundary\r\nContent-Disposition: form-data; name=\"input\"\r\n\r\nx\r\n";
    let at_limit = field.repeat(MAX_MULTIPART_FIELDS - 2) + &video_multipart_body(&[model]);
    let over_limit = format!("{field}{at_limit}");
    assert_local_bad_request(&verifier, video_create_request(&over_limit, Some(model))).await;
    assert_eq!(counts(&upstream), (0, 0, 0));

    let response = verifier
        .forward(video_create_request(&at_limit, Some(model)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        upstream.media_bodies.lock().unwrap()[0],
        at_limit.as_bytes()
    );
}

#[tokio::test]
async fn video_preserves_binary_parts_and_quoted_boundaries() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let mut body = b"--gm-test-boundary\r\nContent-Disposition: form-data; name=\"input_reference\"; filename=\"a b.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00\xff\r\n".to_vec();
    body.extend_from_slice(video_multipart_body(&VIDEO_MODELS).as_bytes());
    let request = media_request(
        Method::POST,
        VIDEOS,
        Some(VIDEO_MODELS[0]),
        Some("multipart/form-data; boundary=\"gm-test-boundary\""),
        Body::from(body.clone()),
    );
    let response = verifier.forward(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(upstream.media_bodies.lock().unwrap().as_slice(), &[body]);
}

#[tokio::test]
async fn incomplete_or_ambiguous_video_framing_is_refused_locally() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let valid = video_multipart_body(&VIDEO_MODELS);
    for invalid in [
        valid
            .trim_end_matches("--gm-test-boundary--\r\n")
            .to_owned(),
        valid.replace("name=\"prompt\"", "name=\"prompt\"; name=\"model\""),
        valid.replace("\r\n", "\n"),
        format!("{valid}{valid}"),
        valid.replace(
            "name=\"prompt\"",
            &format!("name=\"{}\"", "x".repeat(16 * 1024)),
        ),
    ] {
        assert_local_bad_request(
            &verifier,
            video_create_request(&invalid, Some(VIDEO_MODELS[0])),
        )
        .await;
    }
    assert_eq!(counts(&upstream), (0, 0, 0));
    assert_eq!(upstream.media_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn video_requires_one_disposition_per_part() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let valid = video_multipart_body(&VIDEO_MODELS);
    let duplicate = valid.replacen(
        "Content-Disposition:",
        "Content-Disposition: form-data; name=\"prompt\"\r\nContent-Disposition:",
        1,
    );
    assert_local_bad_request(
        &verifier,
        video_create_request(&duplicate, Some(VIDEO_MODELS[0])),
    )
    .await;
    assert_eq!(counts(&upstream), (0, 0, 0));
    assert_eq!(upstream.media_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn invalid_json_media_parameters_are_refused_before_connecting() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let mut request = chat(TARGETS[0]);
    request.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset"),
    );
    assert_local_bad_request(&verifier, request).await;
    assert_eq!(counts(&upstream), (0, 0, 0));
}

#[tokio::test]
async fn ambiguous_video_metadata_is_refused_before_connecting() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let model = VIDEO_MODELS[0];
    let valid = video_multipart_body(&[model]);
    let disposition = "form-data; name=\"model\"";
    for body in [
        valid.replace(disposition, "attachment; name=\"model\""),
        valid.replace(disposition, "form-data; name=\"model\"; name=\"prompt\""),
    ] {
        assert_local_bad_request(&verifier, video_create_request(&body, Some(model))).await;
    }
    let request = media_request(
        Method::POST,
        VIDEOS,
        Some(model),
        Some("multipart/form-data; boundary=gm-test-boundary; boundary=other"),
        Body::from(valid),
    );
    assert_local_bad_request(&verifier, request).await;
    assert_eq!(counts(&upstream), (0, 0, 0));
    assert_eq!(upstream.media_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn media_create_requires_the_route_specific_body_format() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let image = serde_json::json!({"model": IMAGE_MODELS[0]}).to_string();
    let video = video_multipart_body(&VIDEO_MODELS);
    let mut duplicate = image_request(&image, Some(IMAGE_MODELS[0]));
    duplicate
        .headers_mut()
        .append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let mut duplicate_video = video_create_request(&video, Some(VIDEO_MODELS[0]));
    duplicate_video
        .headers_mut()
        .append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    for request in [
        duplicate,
        duplicate_video,
        image_request(
            &serde_json::json!(IMAGE_MODELS).to_string(),
            Some(IMAGE_MODELS[0]),
        ),
        media_request(
            Method::POST,
            IMAGE_GENERATIONS,
            Some(IMAGE_MODELS[0]),
            None,
            Body::from(image),
        ),
        media_request(
            Method::POST,
            VIDEOS,
            Some(VIDEO_MODELS[0]),
            Some("application/json"),
            Body::from(serde_json::json!({"model": VIDEO_MODELS[0]}).to_string()),
        ),
        media_request(
            Method::POST,
            VIDEOS,
            Some(VIDEO_MODELS[0]),
            Some("multipart/form-data"),
            Body::from(video),
        ),
        video_create_request(
            &video_multipart_body(&[&format!("\u{feff}{}", VIDEO_MODELS[0])]),
            Some(VIDEO_MODELS[0]),
        ),
    ] {
        assert_local_bad_request(&verifier, request).await;
    }
    assert_eq!(counts(&upstream), (0, 0, 0));
}

#[tokio::test]
async fn unsupported_media_methods_paths_selectors_and_bodies_return_local_4xx() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let image_json = serde_json::json!({"model": IMAGE_MODELS[0], "prompt": "p"}).to_string();
    let wrong_image_model =
        serde_json::json!({"model": VIDEO_MODELS[0], "prompt": "p"}).to_string();
    let valid_video = video_multipart_body(&[VIDEO_MODELS[0]]);
    let missing_model = "--gm-test-boundary\r\nContent-Disposition: form-data; name=\"prompt\"\r\n\r\np\r\n--gm-test-boundary--\r\n";
    let file_model = format!(
        "--gm-test-boundary\r\nContent-Disposition: form-data; name=\"model\"; filename=\"model.txt\"\r\nContent-Type: text/plain\r\n\r\n{}\r\n--gm-test-boundary--\r\n",
        VIDEO_MODELS[0]
    );

    for request in [
        image_request(&image_json, Some(VIDEO_MODELS[0])),
        image_request(&wrong_image_model, Some(IMAGE_MODELS[0])),
        image_request("{\"model\":\"minimaxai/minimax-h3-image-tee\",\"model\":\"minimaxai/minimax-h3-image-tee\"}", Some(IMAGE_MODELS[0])),
        image_request("{\"prompt\":\"missing model\"}", Some(IMAGE_MODELS[0])),
        media_request(
            Method::POST,
            IMAGE_GENERATIONS,
            Some(IMAGE_MODELS[0]),
            Some("multipart/form-data; boundary=gm-test-boundary"),
            Body::from(image_json.clone()),
        ),
        media_request(Method::POST, IMAGE_GENERATIONS, None, Some("application/json"), Body::from(image_json.clone())),
        image_request(&image_json, Some("moonshotai/kimi-k3.1-pro-tee")),
        media_request(Method::GET, IMAGE_GENERATIONS, Some(IMAGE_MODELS[0]), Some("application/json"), Body::empty()),
        media_request(Method::POST, "/v1/images/generations/extra", Some(IMAGE_MODELS[0]), Some("application/json"), Body::from(image_json.clone())),
        media_request(Method::POST, "/v1/images/generations?size=auto", Some(IMAGE_MODELS[0]), Some("application/json"), Body::from(image_json.clone())),
        video_create_request("{\"model\":\"minimaxai/minimax-h3-tee\"}", Some(VIDEO_MODELS[0])),
        video_create_request(missing_model, Some(VIDEO_MODELS[0])),
        video_create_request(&video_multipart_body(&[VIDEO_MODELS[0], VIDEO_MODELS[0]]), Some(VIDEO_MODELS[0])),
        video_create_request(&video_multipart_body(&[IMAGE_MODELS[0]]), Some(VIDEO_MODELS[0])),
        video_create_request(&file_model, Some(VIDEO_MODELS[0])),
        video_create_request(&valid_video, Some(IMAGE_MODELS[0])),
        video_read_request(Method::DELETE, "/v1/videos/video_abc-123", Some(VIDEO_MODELS[0])),
        video_read_request(Method::POST, "/v1/videos/video_abc-123", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/video_abc-123/", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/video_abc-123/remix", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/video_abc-123/content/remix", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/video_abc-123/content?variant=video", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/../video_abc-123", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/video%2Fabc", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/video.abc", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/video_abc-123", Some("moonshotai/kimi-k3.1-pro-tee")),
        media_request(Method::GET, "/v1/videos/video_abc-123", Some(VIDEO_MODELS[0]), None, Body::from("unexpected body")),
        media_request(Method::POST, "/v1/videos/video_abc-123/remix", Some(VIDEO_MODELS[0]), Some("application/json"), Body::from("{}")),
        media_request(Method::DELETE, "/v1/videos/video_abc-123/content", Some(VIDEO_MODELS[0]), None, Body::empty()),
    ] {
        assert_local_bad_request(&verifier, request).await;
    }

    let too_long_id = format!("/v1/videos/{}/content", "a".repeat(129));
    assert_local_bad_request(
        &verifier,
        video_read_request(Method::GET, &too_long_id, Some(VIDEO_MODELS[0])),
    )
    .await;
    let mut duplicate_selector = image_request(&image_json, Some(IMAGE_MODELS[0]));
    duplicate_selector
        .headers_mut()
        .append(SELECTOR_HEADER, HeaderValue::from_static(IMAGE_MODELS[0]));
    assert_local_bad_request(&verifier, duplicate_selector).await;

    assert_eq!(counts(&upstream), (0, 0, 0));
    assert_eq!(upstream.media_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn media_requests_never_reach_an_unattested_upstream() {
    let (verifier, upstream) = serve(Evidence::Unavailable, Chat::Served, limits()).await;
    let image_body = serde_json::json!({"model": IMAGE_MODELS[0], "prompt": "p"}).to_string();
    let video_body = video_multipart_body(&[VIDEO_MODELS[0]]);
    for request in [
        image_request(&image_body, Some(IMAGE_MODELS[0])),
        video_create_request(&video_body, Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/job", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/job/content", Some(VIDEO_MODELS[0])),
    ] {
        let error = verifier.forward(request).await.unwrap_err();
        assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
    }
    let attempts = 4 * ATTESTATION_ATTEMPTS;
    assert_eq!(counts(&upstream), (attempts, attempts, 0));
    assert_eq!(upstream.media_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn supplier_redirects_end_at_the_verifier_without_a_second_dispatch() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Redirect, limits()).await;
    let image = serde_json::json!({"model": IMAGE_MODELS[0]}).to_string();
    let video = video_multipart_body(&VIDEO_MODELS);
    for request in [
        chat(TARGETS[0]),
        image_request(&image, Some(IMAGE_MODELS[0])),
        video_create_request(&video, Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/job", Some(VIDEO_MODELS[0])),
        video_read_request(Method::GET, "/v1/videos/job/content", Some(VIDEO_MODELS[0])),
        models_request(),
    ] {
        let path = request.uri().path().to_owned();
        let response = if path == MODELS {
            verifier.models(request).await
        } else {
            verifier.forward(request).await
        }
        .unwrap_or_else(|error| error_response(&error));
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{path}");
        assert!(!response.headers().contains_key("location"));
        assert_eq!(verifier.idle_connections(), 0);
    }
    assert_eq!(counts(&upstream), (6, 6, 1));
    assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 1);
    assert_eq!(
        *upstream.media_routes.lock().unwrap(),
        [
            "POST /v1/images/generations",
            "POST /v1/videos",
            "GET /v1/videos/job",
            "GET /v1/videos/job/content"
        ]
    );
}

#[tokio::test]
async fn failed_paid_media_dispatches_are_not_retried() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Dropped, limits()).await;
    let image_body = serde_json::json!({"model": IMAGE_MODELS[0], "prompt": "p"}).to_string();
    let video_body = video_multipart_body(&[VIDEO_MODELS[0]]);
    for request in [
        image_request(&image_body, Some(IMAGE_MODELS[0])),
        video_create_request(&video_body, Some(VIDEO_MODELS[0])),
    ] {
        assert!(verifier.forward(request).await.is_err());
    }
    assert_eq!(
        *upstream.media_routes.lock().unwrap(),
        ["POST /v1/images/generations", "POST /v1/videos"]
    );
    assert_eq!(counts(&upstream), (2, 2, 0));
}

#[tokio::test]
async fn media_create_returns_the_first_upstream_error_response() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Unavailable, limits()).await;
    let image = serde_json::json!({"model": IMAGE_MODELS[0]}).to_string();
    let video = video_multipart_body(&VIDEO_MODELS);
    for request in [
        image_request(&image, Some(IMAGE_MODELS[0])),
        video_create_request(&video, Some(VIDEO_MODELS[0])),
    ] {
        let response = verifier.forward(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_no_supplier_headers(response.headers());
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "unavailable"
        );
        assert_eq!(verifier.idle_connections(), 0);
    }
    assert_eq!(
        *upstream.media_routes.lock().unwrap(),
        ["POST /v1/images/generations", "POST /v1/videos"]
    );
}

#[tokio::test]
async fn model_discovery_requires_an_empty_get_on_the_exact_path() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    for (method, uri, body) in [
        (Method::HEAD, MODELS, ""),
        (Method::POST, MODELS, ""),
        (Method::GET, "/v1/models?limit=1", ""),
        (Method::GET, "/v1/models/extra", ""),
        (Method::GET, MODELS, "{}"),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(AUTHORIZATION, "Bearer kt")
            .body(Body::from(body))
            .unwrap();
        let error = verifier.models(request).await.unwrap_err();
        assert_eq!(error_response(&error).status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(counts(&upstream), (0, 0, 0));
}

#[test]
fn live_and_recorded_evidence_share_the_snp_requirement() {
    let root: Value = serde_json::from_slice(&attestation_body(Evidence::Tdx)).unwrap();
    let result = evidence::snp_fields(&root);
    assert!(result.is_err(), "expected SNP evidence only");
    let error = result.unwrap_err();
    assert!(
        format!("{error:#}").contains("TDX admission is disabled"),
        "{error:#}"
    );
}

#[tokio::test]
async fn tdx_admission_is_disabled_until_a_release_policy_exists() {
    let (verifier, upstream) = serve(Evidence::Tdx, Chat::Served, limits()).await;
    let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
    assert!(
        format!("{error:#}")
            .contains("TDX admission is disabled until a TDX release policy exists"),
        "{error:#}"
    );
    assert_eq!(upstream.chats.load(Ordering::SeqCst), 0);
    assert_eq!(verifier.idle_connections(), 0);
}

#[tokio::test]
async fn a_connection_that_fails_attestation_never_carries_a_chat() {
    for (evidence, expected) in [(Evidence::Unavailable, "502")] {
        let (verifier, upstream) = serve(evidence, Chat::Served, limits()).await;
        let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert_eq!(
            counts(&upstream),
            (3, 3, 0),
            "three attested attempts, no chat"
        );
        assert_eq!(verifier.idle_connections(), 0);
        for (_, headers, body) in upstream.attestation_requests.lock().unwrap().iter() {
            assert_eq!(*body, 0, "an attestation request carries no body");
            assert!(!headers.contains_key("x-buyer-sentinel"));
            assert!(!headers.contains_key(AUTHORIZATION));
        }
    }
}

fn quick_fetch() -> Limits {
    Limits {
        fetch_timeout: Duration::from_millis(300),
        ..Limits::default()
    }
}

#[tokio::test]
async fn an_attestation_body_that_stalls_times_out_and_is_retried() {
    let (verifier, upstream) = serve(Evidence::Stalled, Chat::Served, quick_fetch()).await;
    let result = tokio::time::timeout(Duration::from_secs(10), verifier.forward(chat(TARGETS[0])))
        .await
        .unwrap();
    let error = result.unwrap_err();
    assert!(format!("{error:#}").contains("timed out"), "{error:#}");
    assert_eq!(counts(&upstream), (3, 3, 0), "three attempts, no chat");
    assert_eq!(verifier.idle_connections(), 0);
}

#[tokio::test]
async fn a_model_list_body_that_stalls_times_out_and_retires_its_connection() {
    let (verifier, upstream) =
        serve(Evidence::Genuine, Chat::StalledModelList, quick_fetch()).await;
    let request = Request::builder()
        .uri(MODELS)
        .header(AUTHORIZATION, "Bearer kt")
        .body(Body::empty())
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(10), verifier.models(request))
        .await
        .unwrap();
    assert!(format!("{:#}", result.unwrap_err()).contains("timed out"));
    assert_eq!(verifier.idle_connections(), 0);
    assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn each_event_reaches_the_caller_as_it_arrives() {
    let (verifier, _) = serve(Evidence::Genuine, Chat::FirstEventOnly, limits()).await;
    let response =
        tokio::time::timeout(Duration::from_secs(10), verifier.forward(chat(TARGETS[0])))
            .await
            .unwrap()
            .unwrap();
    let mut body = response.into_body();
    let first = tokio::time::timeout(Duration::from_secs(10), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first.into_data().unwrap(), FIRST_EVENT);
}

#[tokio::test]
async fn supplier_trailers_are_removed_on_the_forwarding_path() {
    let (verifier, _) = serve(Evidence::Genuine, Chat::Trailed, limits()).await;
    let mut request = chat(TARGETS[0]);
    request
        .headers_mut()
        .insert("te", HeaderValue::from_static("trailers"));
    let response = verifier.forward(request).await.unwrap();
    assert!(!response.headers().contains_key("trailer"));
    let collected = response.into_body().collect().await.unwrap();
    let trailers = collected.trailers().cloned().unwrap();
    assert_eq!(trailers["x-request-cost"], "kept");
    assert!(!trailers.contains_key("x-kubetee-attestation-quote"));
    assert!(!trailers.contains_key("x-litellm-key-spend"));
    assert_eq!(collected.to_bytes(), FIRST_EVENT);
}

#[tokio::test]
async fn a_chat_body_that_stalls_is_refused_before_any_connection() {
    let slow_caller = Limits {
        request_read_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, slow_caller).await;
    let mut request = chat(TARGETS[0]);
    *request.body_mut() = Body::new(Frames::stalling(Bytes::from_static(b"{\"model\":")));
    let result = tokio::time::timeout(Duration::from_secs(10), verifier.forward(request))
        .await
        .unwrap();
    assert!(format!("{:#}", result.unwrap_err()).contains("timed out"));
    assert_eq!(counts(&upstream), (0, 0, 0));
}

#[tokio::test]
async fn a_failed_chat_is_never_retried_and_its_connection_is_retired() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Dropped, limits()).await;
    assert!(verifier.forward(chat(TARGETS[0])).await.is_err());
    assert_eq!(counts(&upstream), (1, 1, 1));
    assert_eq!(verifier.idle_connections(), 0);
}

#[tokio::test]
async fn an_upstream_error_status_passes_through() {
    for (upstream, status, body) in [
        (
            Chat::Unauthorized,
            StatusCode::UNAUTHORIZED,
            "{\"error\":\"unauthorized\"}",
        ),
        (
            Chat::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
        ),
    ] {
        let (verifier, _) = serve(Evidence::Genuine, upstream, limits()).await;
        let response = verifier.forward(chat(TARGETS[0])).await.unwrap();
        assert_eq!(response.status(), status);
        assert_no_supplier_headers(response.headers());
        let received = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(received, body.as_bytes());
        assert_eq!(verifier.idle_connections(), 0);
    }
}

#[tokio::test]
async fn the_model_list_is_fetched_on_an_attested_connection_and_narrowed() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let request = Request::builder()
        .uri(MODELS)
        .header(AUTHORIZATION, "Bearer kt")
        .body(Body::empty())
        .unwrap();
    let response = verifier.models(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_supplier_headers(response.headers());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let list: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        list["data"],
        serde_json::json!([
            {"id": "moonshotai/kimi-k3.1-pro-tee", "object": "model"},
            {"id": "minimaxai/minimax-h3-image-tee", "object": "model"},
            {"id": "minimaxai/minimax-h3-tee", "object": "model"},
        ])
    );
    round_trip(&verifier, TARGETS[0]).await;
    assert_eq!(
        counts(&upstream),
        (1, 1, 1),
        "one attested connection serves the chat model and model list"
    );
}

#[tokio::test]
async fn a_supplier_model_list_error_passes_through_without_supplier_headers() {
    let body = r#"{"error":"supplier failure"}"#;
    for (upstream, status) in [
        (401, StatusCode::UNAUTHORIZED),
        (503, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let response = discover(upstream, body).await;
        assert_eq!(response.status(), status);
        assert_no_supplier_headers(response.headers());
        let received = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(received, body.as_bytes());
    }
}

async fn discover(status: u16, body: &'static str) -> Response<Body> {
    let (verifier, upstream) =
        serve(Evidence::Genuine, Chat::ModelList(status, body), limits()).await;
    let request = models_request();
    let result = verifier.models(request).await;
    assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 1);
    if status >= 400 {
        assert_eq!(verifier.idle_connections(), 0);
    }
    result.unwrap_or_else(|error| error_response(&error))
}

#[tokio::test]
async fn discovery_does_not_relay_partial_or_unexpected_success_responses() {
    // Even a syntactically complete page is not the requested full catalog.
    for status in [206, 202, 304] {
        let body = if status == 304 {
            ""
        } else {
            r#"{"data":[{"id":"retired"}]}"#
        };
        let response = discover(status, body).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{status}");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
            "Invalid KubeTEE model list"
        );
    }
}

#[tokio::test]
async fn discovery_does_not_turn_the_first_page_into_a_complete_catalog() {
    // Both pages are well formed and name a supported model. Only the
    // pagination flag distinguishes the incomplete answer.
    let complete = r#"{"data":[{"id":"moonshotai/kimi-k3.1-pro-tee"}],"has_more":false}"#;
    let partial = r#"{"data":[{"id":"moonshotai/kimi-k3.1-pro-tee"}],"has_more":true}"#;
    assert_eq!(discover(200, complete).await.status(), StatusCode::OK);
    assert_eq!(
        discover(200, partial).await.status(),
        StatusCode::BAD_GATEWAY
    );
}

#[tokio::test]
async fn discovery_distinguishes_invalid_lists_from_empty_catalogs() {
    for body in [
        r#"{"error":"unavailable"}"#,
        r#"{"data":[],"error":{"message":"unavailable"}}"#,
        r#"{"data":[],"has_more":"true"}"#,
        r#"{"data":{}}"#,
        r#"{"data":[],"data":[]}"#,
        r#"{"data":[null]}"#,
        r#"{"data":[{"object":"model"}]}"#,
        r#"{"data":[{"id":42}]}"#,
        r#"{"data":[{"id":""}]}"#,
        r#"{"data":[{"id":"   "}]}"#,
        r#"{"data":[{"id":"moonshotai/kimi-k3.1-pro-tee"},{}]}"#,
    ] {
        let response = discover(200, body).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{body}");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
            "Invalid KubeTEE model list"
        );
    }
    for body in [r#"{"data":[]}"#, r#"{"data":[],"error":null}"#] {
        let empty = discover(200, body).await;
        assert_eq!(empty.status(), StatusCode::OK);
        let bytes = empty.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["data"],
            serde_json::json!([])
        );
    }
}

#[test]
fn discovery_parses_on_a_bounded_blocking_worker() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
        // Warm the connection so the only work waiting for the blocked
        // worker is catalog parsing, never attestation or upload parsing.
        round_trip(&verifier, TARGETS[0]).await;
        let (release, pause) = tokio::sync::oneshot::channel::<()>();
        let worker = tokio::task::spawn_blocking(move || pause.blocking_recv());
        let request = Request::builder()
            .uri(MODELS)
            .header(AUTHORIZATION, "Bearer kt")
            .body(Body::empty())
            .unwrap();
        let mut discovery = Box::pin(verifier.models(request));
        let waiting = async {
            while verifier.parser_slots.available_permits() == MAX_CONCURRENT_PARSERS {
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            result = &mut discovery => panic!("discovery finished with the worker busy: {result:?}"),
            result = timeout(Duration::from_secs(5), waiting) => result.unwrap(),
        }
        assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 1);
        assert_eq!(verifier.parser_slots.available_permits(), MAX_CONCURRENT_PARSERS - 1);
        release.send(()).unwrap();
        worker.await.unwrap().unwrap();
        assert_eq!(discovery.await.unwrap().status(), StatusCode::OK);
        assert_eq!(verifier.parser_slots.available_permits(), MAX_CONCURRENT_PARSERS);
    });
}

#[tokio::test]
async fn rewritten_discovery_removes_original_representation_metadata() {
    let response = discover(200, r#"{"data":[{"id":"retired"}]}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-request-id"], "catalog");
    assert!(!response.headers().contains_key("trailer"));
    assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
    for name in ["etag", "content-digest", "content-length"] {
        assert!(!response.headers().contains_key(name), "{name}");
    }
}

#[tokio::test]
async fn the_model_list_is_never_fetched_on_a_connection_that_failed_attestation() {
    let (verifier, upstream) = serve(Evidence::Tdx, Chat::Served, limits()).await;
    let request = models_request();
    assert!(verifier.models(request).await.is_err());
    assert_eq!(counts(&upstream), (3, 3, 0));
    assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn preflight_reports_the_attested_replica() {
    let (verifier, _) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let attested = verifier.preflight().await.unwrap();
    assert_eq!(attested.pod, "litellm-b7b8c4497-f8p85");
    assert_eq!(attested.replay.reference.version, 74);
    assert_eq!(
        verifier.idle_connections(),
        0,
        "a preflight connection is not pooled"
    );
}

async fn assert_snp_inference_refused(
    policy: SnpReference,
    evidence: Evidence,
    expected_error: &str,
) {
    let (verifier, upstream) = serve_snp(policy, evidence).await;
    let chat_error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
    assert!(
        format!("{chat_error:#}").contains(expected_error),
        "{chat_error:#}"
    );
    assert_eq!(upstream.chats.load(Ordering::SeqCst), 0);
    let request = Request::builder()
        .uri(MODELS)
        .header(AUTHORIZATION, "Bearer kt")
        .body(Body::empty())
        .unwrap();
    let models_error = verifier.models(request).await.unwrap_err();
    assert!(
        format!("{models_error:#}").contains(expected_error),
        "{models_error:#}"
    );
    assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 0);
    assert_eq!(upstream.chats.load(Ordering::SeqCst), 0);
    assert_eq!(upstream.attestations.load(Ordering::SeqCst), 6);
    assert_eq!(verifier.idle_connections(), 0);
}

#[tokio::test]
async fn supplier_approval_alone_never_dispatches_chat_media_or_discovery() {
    // Change only the compiled approval list. Keep the signed v74 document,
    // captured hardware evidence and working AMD CRL from the positive path.
    let (mut verifier, upstream) = serve_admitted_snp().await;
    let report = captured_snp_report();
    let now = (verifier.clock)();
    verifier.references.appraise_at(&report, now).unwrap();
    verifier.references = reference::ReferenceCache::from_signed_snapshot_for_test(
        SNP_CAPTURE_REFERENCE,
        &reference::pinned_verifying_key().unwrap(),
        snp_capture_clock(),
    )
    .await
    .unwrap();
    let reason = verifier.references.appraise_at(&report, now).unwrap_err();
    assert!(
        reason.to_string().contains("active release set"),
        "{reason:#}"
    );

    let image = serde_json::json!({"model": IMAGE_MODELS[0]}).to_string();
    let video = video_multipart_body(&VIDEO_MODELS);
    for request in [
        chat(TARGETS[0]),
        image_request(&image, Some(IMAGE_MODELS[0])),
        video_create_request(&video, Some(VIDEO_MODELS[0])),
        models_request(),
    ] {
        let error = if request.uri().path() == MODELS {
            verifier.models(request).await
        } else {
            verifier.forward(request).await
        }
        .unwrap_err();
        assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
        assert!(
            format!("{error:#}").contains("authenticated reference appraisal"),
            "{error:#}"
        );
    }
    let attempts = 4 * ATTESTATION_ATTEMPTS;
    assert_eq!(counts(&upstream), (attempts, attempts, 0));
    assert_eq!(upstream.media_requests.load(Ordering::SeqCst), 0);
    assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 0);
    assert_eq!(verifier.idle_connections(), 0);
}

#[tokio::test]
async fn genuine_snp_without_a_release_pair_makes_no_forward_or_model_inference_call() {
    assert_snp_inference_refused(SnpReference::Nonmember, Evidence::Snp, "reference").await;
}

#[tokio::test]
async fn genuine_snp_revocation_wins_and_makes_no_forward_or_model_inference_call() {
    assert_snp_inference_refused(SnpReference::Revoked, Evidence::Snp, "reference").await;
}

#[tokio::test]
async fn genuine_snp_without_a_reference_or_initdata_makes_no_inference_call() {
    assert_snp_inference_refused(
        SnpReference::Missing,
        Evidence::Snp,
        "no live refresh transport",
    )
    .await;
    assert_snp_inference_refused(
        SnpReference::Healthy,
        Evidence::SnpMissingInitData,
        "vm_config",
    )
    .await;
}

#[tokio::test]
async fn a_genuine_snp_capture_served_under_a_released_tls_key_makes_no_inference_call() {
    // Genuine hardware evidence; the serving key is named in the keyset but is
    // not the quote-bound per-boot key, so custody fails before appraisal.
    assert_snp_inference_refused(
        SnpReference::Healthy,
        Evidence::SnpPreCustody,
        "TLS key custody",
    )
    .await;
}

#[tokio::test]
async fn a_signed_reference_cannot_bypass_a_required_amd_intermediate_crl() {
    assert_snp_inference_refused(
        SnpReference::MissingCrl,
        Evidence::Snp,
        "no genuine AMD CRL",
    )
    .await;
}

/// A genuine SNP upstream that admission accepts: the capture, the signed
/// release document that lists it under `KubeTEE`'s pinned key, and AMD's CRL.
async fn serve_admitted_snp() -> (KubeteeVerifier, Arc<Upstream>) {
    serve(Evidence::Snp, Chat::Served, limits()).await
}

/// The same upstream under a synthetic document key, so the test can publish
/// later versions of the release document.
async fn serve_admitted_snp_with_updates() -> (KubeteeVerifier, Arc<Upstream>) {
    serve_snp(SnpReference::Healthy, Evidence::Snp).await
}

/// Attest one SNP connection and pool it, as a served chat leaves it. Its
/// expiry is the earliest keyset, AMD certificate or CRL deadline.
async fn pool_one_admitted_connection(verifier: &KubeteeVerifier) {
    let (connection, _) = verifier.connect_and_attest().await.unwrap();
    assert!(connection.approval.is_some());
    assert!(connection.expires_at.is_some());
    assert!(verifier.pool.usable(&connection));
    verifier.pool.give_back(connection);
    assert_eq!(verifier.idle_connections(), 1);
}

/// The next version of the capture's release document, changed by `change`,
/// which is given the capture's chip id and measurement in hex.
fn next_capture_reference(change: impl FnOnce(&mut Value, &str, &str)) -> Vec<u8> {
    let report = captured_snp_report();
    let mut document: Value = serde_json::from_slice(SNP_CAPTURE_REFERENCE).unwrap();
    document.as_object_mut().unwrap().remove("signature");
    document["version"] = (document["version"].as_u64().unwrap() + 1).into();
    change(
        &mut document,
        &hex::encode(report.chip_id),
        &hex::encode(report.measurement),
    );
    reference::synthetic_signed_snapshot_for_test(document)
        .unwrap()
        .0
}

async fn assert_pooled_connection_retired_by(change: impl FnOnce(&mut Value, &str, &str)) {
    let (verifier, upstream) = serve_admitted_snp_with_updates().await;
    pool_one_admitted_connection(&verifier).await;
    verifier
        .references
        .publish_for_test(&next_capture_reference(change))
        .await
        .unwrap();

    let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
    assert!(format!("{error:#}").contains("reference"), "{error:#}");
    assert_eq!(verifier.idle_connections(), 0);
    assert_eq!(
        upstream.chats.load(Ordering::SeqCst),
        0,
        "a chat was sent on a connection that lost its approval"
    );
    assert!(
        upstream.attestations.load(Ordering::SeqCst) > 1,
        "the pooled connection was not replaced by a fresh attestation"
    );
}

#[tokio::test]
async fn a_pooled_snp_connection_observes_a_new_denylist_before_sending() {
    let (mut verifier, upstream) = serve_admitted_snp().await;
    verifier
        .references
        .deny_after_refresh(&captured_release_approvals()[0])
        .await
        .unwrap();
    pool_one_admitted_connection(&verifier).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    assert!(verifier.forward(chat(TARGETS[0])).await.is_err());
    assert_eq!(counts(&upstream).2, 0);
}

#[tokio::test]
async fn a_pooled_snp_connection_carries_a_chat_while_its_approval_holds() {
    let (verifier, upstream) = serve_admitted_snp_with_updates().await;
    pool_one_admitted_connection(&verifier).await;
    assert_eq!(round_trip(&verifier, TARGETS[0]).await.1, SSE.as_bytes());
    assert_eq!(counts(&upstream), (1, 1, 1));
    assert_eq!(verifier.idle_connections(), 1);
}

#[tokio::test]
async fn a_pooled_snp_connection_is_retired_when_its_chip_is_revoked() {
    assert_pooled_connection_retired_by(|document, chip, _| {
        let identity = &mut document["attestation"]["machine_identity"];
        identity["active"]
            .as_array_mut()
            .unwrap()
            .retain(|entry| entry["chip_id"].as_str() != Some(chip));
        identity["revoked"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"type": "amd-sev-snp-chip-id", "chip_id": chip}));
    })
    .await;
}

#[tokio::test]
async fn pooled_release_updates_require_an_advancing_signed_version() {
    let (verifier, upstream) = serve_admitted_snp_with_updates().await;
    pool_one_admitted_connection(&verifier).await;
    let cache = &verifier.references;
    let original = next_capture_reference(|_, _, _| {});
    cache.publish_for_test(&original).await.unwrap();
    let older = next_capture_reference(|document, _, _| {
        document["version"] = (document["version"].as_u64().unwrap() - 1).into();
        document["release_measurements"] = serde_json::json!([]);
    });
    let error = cache.publish_for_test(&older).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("below the highest version"),
        "{error:#}"
    );
    round_trip(&verifier, TARGETS[0]).await;
    assert_eq!(counts(&upstream), (1, 1, 1));
}

#[tokio::test]
async fn a_pooled_snp_connection_is_retired_when_its_release_is_withdrawn() {
    assert_pooled_connection_retired_by(|document, _, measurement| {
        document["release_measurements"]
            .as_array_mut()
            .unwrap()
            .retain(|entry| entry["measurement"].as_str() != Some(measurement));
    })
    .await;
}

#[tokio::test]
async fn a_pooled_snp_connection_is_retired_when_the_whole_fleet_is_withdrawn() {
    assert_pooled_connection_retired_by(|document, _, _| {
        document["attestation"]["machine_identity"]["active"] = Vec::<Value>::new().into();
    })
    .await;
}

#[tokio::test]
async fn a_leased_snp_connection_is_not_pooled_again_after_its_chip_is_revoked() {
    let (verifier, upstream) = serve_admitted_snp_with_updates().await;
    pool_one_admitted_connection(&verifier).await;
    let response = verifier.forward(chat(TARGETS[0])).await.unwrap();
    verifier
        .references
        .publish_for_test(&next_capture_reference(|document, _, _| {
            document["attestation"]["machine_identity"]["active"] = Vec::<Value>::new().into();
        }))
        .await
        .unwrap();
    response.into_body().collect().await.unwrap();
    assert_eq!(verifier.idle_connections(), 0);
    assert_eq!(counts(&upstream), (1, 1, 1));
}

#[tokio::test]
async fn an_admitted_snp_connection_yields_the_recorded_receipt() {
    let (verifier, _) = serve_admitted_snp().await;
    let attestation = verifier.preflight().await.unwrap();
    let receipt = attestation.replay.to_json().unwrap();
    if std::env::var_os("GM_WRITE_SNP_RECEIPT_FIXTURE").is_some() {
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/kubetee/snp/appraisal-receipt-v1.json"
            ),
            &receipt,
        )
        .unwrap();
    }
    assert!(
        receipt == SNP_RECEIPT,
        "the receipt format changed: bump snp_receipt::SCHEMA and record a new fixture"
    );
}

fn receipt_value() -> Value {
    serde_json::from_slice(SNP_RECEIPT).unwrap()
}

fn replay(receipt: &Value) -> Result<snp_receipt::Replayed> {
    snp_receipt::verify_under(
        &serde_json::to_vec(receipt).unwrap(),
        &reference::pinned_verifying_key()?,
        captured_release_approvals(),
    )
}

/// Rewrite the attestation response a receipt holds.
fn with_response(receipt: &mut Value, change: impl FnOnce(&mut Value)) {
    let mut response: Value = serde_json::from_slice(
        &STANDARD
            .decode(receipt["attestation_response"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    change(&mut response);
    receipt["attestation_response"] = STANDARD
        .encode(serde_json::to_vec(&response).unwrap())
        .into();
}

#[test]
fn the_recorded_receipt_alone_repeats_the_whole_admission() {
    let replayed = snp_receipt::verify_under(
        SNP_RECEIPT,
        &reference::pinned_verifying_key().unwrap(),
        captured_release_approvals(),
    )
    .unwrap();
    let report = captured_snp_report();
    assert_eq!(replayed.verified_at, snp_capture_clock()());
    assert_eq!(replayed.pod, "litellm-b7b8c4497-f8p85");
    assert_eq!(replayed.measurement, report.measurement);
    assert_eq!(replayed.host_data, report.host_data);
    assert_eq!(replayed.chip_id, report.chip_id);
    assert_eq!(replayed.reference_version, 74);
    assert_eq!(
        replayed.keyset_not_after,
        "2027-03-08T09:30:39Z".parse::<DateTime<Utc>>().unwrap()
    );
}

#[test]
fn production_defaults_reject_the_historical_snp_receipt() {
    let error = snp_receipt::verify(SNP_RECEIPT).unwrap_err();
    assert!(
        format!("{error:#}").contains("compiled release set"),
        "{error:#}"
    );
}

type ReceiptChange = Box<dyn Fn(&mut Value)>;

fn assert_no_replay(cases: Vec<(&str, ReceiptChange, &str)>) {
    replay(&receipt_value()).unwrap();
    for (name, change, expected) in cases {
        let mut receipt = receipt_value();
        change(&mut receipt);
        let error = replay(&receipt).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{name}: {error:#}");
    }
}

#[test]
fn a_receipt_whose_attestation_response_lost_an_admission_input_does_not_replay() {
    let response = |change: fn(&mut Value)| -> ReceiptChange {
        Box::new(move |receipt| with_response(receipt, change))
    };
    assert_no_replay(vec![
        (
            "invalid raw report padding",
            response(|body| {
                let report = &mut body["evidence"]["snp"]["raw_report"];
                let bytes = STANDARD.decode(report.as_str().unwrap()).unwrap();
                *report = format!("{}==", URL_SAFE_NO_PAD.encode(bytes)).into();
            }),
            "decode evidence.snp.raw_report",
        ),
        (
            "wrong report data type",
            response(|body| body["evidence"]["quote_report_data"] = true.into()),
            "quote_report_data",
        ),
        (
            "no key_possession",
            response(|body| {
                body.as_object_mut().unwrap().remove("key_possession");
            }),
            "no key_possession",
        ),
        (
            "key_possession by another key",
            response(|body| {
                let other = PerBootKey::es256().possession(&[7; 64]);
                body["key_possession"]["signature_b64"] = other.signature_b64.into();
            }),
            "key-possession signature does not verify",
        ),
        (
            "reserved TCB byte in the signed report",
            response(|body| {
                let snp = &mut body["evidence"]["snp"];
                let mut report = URL_SAFE_NO_PAD
                    .decode(snp["raw_report"].as_str().unwrap().trim_end_matches('='))
                    .or_else(|_| STANDARD.decode(snp["raw_report"].as_str().unwrap()))
                    .unwrap();
                report[0x3a] = 1;
                snp["raw_report_sha256"] = hex::encode(Sha256::digest(&report)).into();
                snp["raw_report"] = STANDARD.encode(report).into();
            }),
            "SNP report signature does NOT verify",
        ),
        (
            "no InitData",
            response(|body| {
                body["evidence"]
                    .as_object_mut()
                    .unwrap()
                    .remove("vm_config");
            }),
            "vm_config",
        ),
    ]);
}

#[test]
fn replay_requires_named_receipt_fields() {
    let mut receipt = receipt_value();
    let crl = &receipt["crl"];
    receipt["crl"] = serde_json::json!([
        crl["generation"],
        crl["source"],
        crl["der"],
        crl["last_update"],
        crl["next_update"]
    ]);
    assert!(replay(&receipt)
        .unwrap_err()
        .to_string()
        .contains("crl must be an object"));
    let mut receipt = receipt_value();
    let doc = &receipt["reference"];
    receipt["reference"] = serde_json::json!([
        doc["version"],
        doc["original_document"],
        doc["canonical_sha256"]
    ]);
    assert!(replay(&receipt)
        .unwrap_err()
        .to_string()
        .contains("reference must be an object"));
    let r = receipt_value();
    let positional = serde_json::json!([
        r["schema"],
        r["verified_at"],
        r["caller_nonce"],
        r["attestation_response"],
        r["tls_leaf_der"],
        r["crl"],
        r["reference"]
    ]);
    assert!(replay(&positional)
        .unwrap_err()
        .to_string()
        .contains("receipt must be an object"));
}

#[test]
fn replay_requires_the_canonical_nonce_sent_by_the_verifier() {
    let mut receipt = receipt_value();
    // The echo still agrees with the receipt, but neither equals the signed statement.
    let nonce = receipt["caller_nonce"]
        .as_str()
        .unwrap()
        .to_ascii_uppercase();
    receipt["caller_nonce"] = nonce.clone().into();
    with_response(&mut receipt, |body| body["nonce"] = nonce.into());
    let error = replay(&receipt).unwrap_err();
    assert!(
        format!("{error:#}").contains("statement names a different nonce"),
        "{error:#}"
    );
}

#[test]
fn replay_requires_exactly_one_der_leaf() {
    assert_no_replay(vec![(
        "trailing bytes",
        Box::new(|receipt| {
            receipt["tls_leaf_der"] = STANDARD.encode([SNP_CAPTURE_LEAF, b"x"].concat()).into();
        }),
        "trailing bytes",
    )]);
}

#[test]
fn a_receipt_with_another_nonce_leaf_document_crl_time_or_shape_does_not_replay() {
    assert_no_replay(vec![
        (
            "another nonce",
            Box::new(|receipt| receipt["caller_nonce"] = hex::encode([9_u8; 32]).into()),
            "nonce",
        ),
        (
            "another TLS leaf",
            Box::new(|receipt| {
                receipt["tls_leaf_der"] = STANDARD.encode(SNP_PRE_CUSTODY_LEAF).into();
            }),
            "serving key",
        ),
        (
            "an older release document",
            Box::new(|receipt| {
                receipt["reference"]["original_document"] = STANDARD
                    .encode(include_bytes!(
                        "../../tests/fixtures/kubetee/snp/tee-measurements-v17.json"
                    ))
                    .into();
            }),
            "reference",
        ),
        (
            "a release document under another key",
            Box::new(|receipt| {
                let mut document: Value = serde_json::from_slice(SNP_CAPTURE_REFERENCE).unwrap();
                document.as_object_mut().unwrap().remove("signature");
                let (resigned, _) =
                    reference::synthetic_signed_snapshot_for_test(document).unwrap();
                receipt["reference"]["original_document"] = STANDARD.encode(resigned).into();
            }),
            "signature does not verify",
        ),
        (
            "a misstated document version",
            Box::new(|receipt| receipt["reference"]["version"] = 75.into()),
            "misstates its release document",
        ),
        (
            "a CRL from another issuer",
            Box::new(|receipt| {
                receipt["crl"]["der"] = STANDARD
                    .encode(include_bytes!(
                        "../../tests/fixtures/kubetee/snp/collateral/valid-crl.der"
                    ))
                    .into();
            }),
            "CRL",
        ),
        (
            "a CRL from another source",
            Box::new(|receipt| receipt["crl"]["source"] = "https://example.invalid/crl".into()),
            "source",
        ),
        (
            "a time before the release document",
            Box::new(|receipt| receipt["verified_at"] = "2026-12-08T04:00:00Z".into()),
            "not yet valid",
        ),
        (
            "a time after the CRL",
            Box::new(|receipt| receipt["verified_at"] = "2027-01-09T01:00:00Z".into()),
            "expired at next_update",
        ),
        (
            "a time after the keyset",
            Box::new(|receipt| receipt["verified_at"] = "2027-03-08T09:30:39Z".into()),
            "keyset is expired",
        ),
        (
            "another schema",
            Box::new(|receipt| receipt["schema"] = "gm.kubetee.snp-appraisal-receipt/2".into()),
            "schema",
        ),
        (
            "an unknown field",
            Box::new(|receipt| receipt["approved"] = true.into()),
            "unknown field",
        ),
        (
            "a missing field",
            Box::new(|receipt| {
                receipt.as_object_mut().unwrap().remove("crl");
            }),
            "missing field",
        ),
    ]);
}

#[tokio::test]
async fn v2_report_input_mismatch_refuses_dispatch() {
    let (verifier, upstream) = serve(Evidence::WrongReportInput, Chat::Served, limits()).await;
    let result = verifier.forward(chat(TARGETS[0])).await;
    assert_eq!(
        counts(&upstream),
        (ATTESTATION_ATTEMPTS, ATTESTATION_ATTEMPTS, 0)
    );
    let error = result.unwrap_err();
    assert!(
        format!("{error:#}").contains("report_data_input"),
        "{error:#}"
    );
    assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
    assert_eq!(verifier.idle_connections(), 0);
}

#[test]
fn v2_replay_requires_report_input() {
    let mut receipt = receipt_value();
    with_response(&mut receipt, |body| {
        body.as_object_mut().unwrap().remove("report_data_input");
    });
    let result = replay(&receipt);
    assert!(result.is_err(), "replayed without report_data_input");
    assert!(format!("{:#}", result.unwrap_err()).contains("report_data_input"));
}

#[test]
fn v2_replay_requires_a_current_tls_leaf() {
    let receipt = receipt_value();
    let response = STANDARD
        .decode(receipt["attestation_response"].as_str().unwrap())
        .unwrap();
    let leaf = STANDARD
        .decode(receipt["tls_leaf_der"].as_str().unwrap())
        .unwrap();
    let nonce = receipt["caller_nonce"].as_str().unwrap();
    let before = "2026-12-08T09:30:39Z".parse().unwrap();
    let error = BindingGuard::run(&response, nonce, &leaf, before).unwrap_err();
    assert!(format!("{error:#}").contains("TLS certificate is not yet valid"));
    let current = "2026-12-08T09:30:40Z".parse().unwrap();
    BindingGuard::run(&response, nonce, &leaf, current).unwrap();
}

#[tokio::test]
async fn positional_proof_is_refused_before_dispatch() {
    let (verifier, upstream) = serve(Evidence::PositionalProof, Chat::Served, limits()).await;
    let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
    assert!(format!("{error:#}").contains("key_possession"), "{error:#}");
    assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
    assert_eq!(counts(&upstream), (3, 3, 0));
}

#[tokio::test]
async fn missing_snp_admission_fields_are_refused_before_dispatch() {
    for field in ["pod", "nonce", "key_possession", "spec_version"] {
        let (verifier, upstream) =
            serve(Evidence::MissingField(field), Chat::Served, limits()).await;
        let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
        assert!(format!("{error:#}").contains(field), "{field}: {error:#}");
        assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            counts(&upstream),
            (ATTESTATION_ATTEMPTS, ATTESTATION_ATTEMPTS, 0)
        );
        assert_eq!(verifier.idle_connections(), 0);
    }
}

#[tokio::test]
async fn malformed_utf8_in_an_unselected_json_field_is_refused() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let mut request = chat(TARGETS[0]);
    let mut json = format!(r#"{{"model":"{}","prompt":""#, TARGETS[0]).into_bytes();
    json.extend_from_slice(b"\xff\"}");
    *request.body_mut() = Body::from(json);
    assert_local_bad_request(&verifier, request).await;
    assert_eq!(counts(&upstream), (0, 0, 0));
}

#[tokio::test]
async fn malformed_report_data_padding_refuses_dispatch() {
    let (verifier, upstream) = serve(Evidence::MalformedReportData, Chat::Served, limits()).await;
    let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("decode evidence.quote_report_data"),
        "{error:#}"
    );
    assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        counts(&upstream),
        (ATTESTATION_ATTEMPTS, ATTESTATION_ATTEMPTS, 0)
    );
    assert_eq!(verifier.idle_connections(), 0);
    for (_, headers, size) in upstream.attestation_requests.lock().unwrap().iter() {
        assert!(!headers.contains_key(AUTHORIZATION));
        assert_eq!(*size, 0);
    }
}

#[tokio::test]
async fn missing_quote_report_data_refuses_dispatch() {
    let (verifier, upstream) = serve(Evidence::SnpMissingReportData, Chat::Served, limits()).await;
    let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("quote_report_data"),
        "{error:#}"
    );
    assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
    assert_eq!(counts(&upstream), (3, 3, 0));
    assert_eq!(verifier.idle_connections(), 0);
}

#[tokio::test]
async fn chat_requires_the_exact_target_and_json_before_connecting() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let mut query = chat(TARGETS[0]);
    *query.uri_mut() = Uri::from_static("/v1/chat/completions?extra=1");
    let mut missing = chat(TARGETS[0]);
    missing.headers_mut().remove(CONTENT_TYPE);
    let mut wrong = chat(TARGETS[0]);
    wrong
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    let mut repeated = chat(TARGETS[0]);
    repeated
        .headers_mut()
        .append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    for request in [query, missing, wrong, repeated] {
        assert_local_bad_request(&verifier, request).await;
    }
    assert_eq!(counts(&upstream), (0, 0, 0));
}

#[tokio::test]
async fn every_route_requires_one_worker_credential_before_connecting() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let image = serde_json::json!({"model": IMAGE_MODELS[0]}).to_string();
    for keys in [
        vec![],
        vec!["Basic kt"],
        vec!["Bearer "],
        vec!["Bearer a b"],
        vec!["Bearer kt"; 2],
    ] {
        for mut request in [
            chat(TARGETS[0]),
            image_request(&image, Some(IMAGE_MODELS[0])),
            video_create_request(&video_multipart_body(&VIDEO_MODELS), Some(VIDEO_MODELS[0])),
            video_read_request(Method::GET, "/v1/videos/job", Some(VIDEO_MODELS[0])),
            models_request(),
        ] {
            request.headers_mut().remove(AUTHORIZATION);
            for &key in &keys {
                request
                    .headers_mut()
                    .append(AUTHORIZATION, HeaderValue::from_static(key));
            }
            let error = if request.uri().path() == MODELS {
                verifier.models(request).await
            } else {
                verifier.forward(request).await
            }
            .unwrap_err();
            assert_eq!(error_response(&error).status(), StatusCode::BAD_REQUEST);
        }
    }
    assert_eq!(counts(&upstream), (0, 0, 0));
    assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 0);
    assert_eq!(upstream.media_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn only_documented_headers_reach_chat_and_media() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let image = serde_json::json!({"model": IMAGE_MODELS[0]}).to_string();
    for mut request in [
        chat(TARGETS[0]),
        image_request(&image, Some(IMAGE_MODELS[0])),
    ] {
        for name in ["cookie", "x-gm-node-key", "x-custom", "x-forwarded-proto"] {
            request
                .headers_mut()
                .insert(name, HeaderValue::from_static("local"));
        }
        request
            .headers_mut()
            .insert("accept", HeaderValue::from_static("application/json"));
        let response = verifier.forward(request).await.unwrap();
        response.into_body().collect().await.unwrap();
    }
    for sent in [&upstream.chat_headers, &upstream.media_headers] {
        let headers = sent.lock().unwrap().remove(0);
        assert_eq!(headers[AUTHORIZATION], "Bearer kt");
        assert_eq!(headers["accept"], "application/json");
        for name in headers.keys() {
            assert!(
                matches!(
                    name.as_str(),
                    "authorization" | "host" | "content-type" | "accept" | "content-length"
                ),
                "{name}"
            );
        }
    }
}

#[tokio::test]
async fn the_local_tls_leaf_cannot_admit_the_captured_keyset() {
    let (verifier, upstream) = serve(Evidence::ActualTestLeaf, Chat::Served, limits()).await;
    let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
    assert!(format!("{error:#}").contains("serving key"), "{error:#}");
    assert_eq!(error_response(&error).status(), StatusCode::BAD_GATEWAY);
    assert_eq!(counts(&upstream), (3, 3, 0));
    assert_eq!(verifier.idle_connections(), 0);
}

#[tokio::test]
async fn incomplete_admission_is_never_reusable() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    for missing_approval in [true, false] {
        let mut connection = verifier.checkout().await.unwrap();
        assert!(verifier.pool.usable(&connection));
        if missing_approval {
            connection.approval = None;
        } else {
            connection.expires_at = None;
        }
        assert!(!verifier.pool.usable(&connection));
        verifier.pool.give_back(connection);
        assert_eq!(verifier.idle_connections(), 0);
    }
    assert_eq!(counts(&upstream), (2, 2, 0));
}
