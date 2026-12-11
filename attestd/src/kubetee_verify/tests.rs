#![expect(
    clippy::unwrap_used,
    reason = "test fixtures intentionally fail hard on malformed local values"
)]
#![expect(
    clippy::panic,
    reason = "test helpers assert the recorded TDX fixture shape"
)]

//! The hardware evidence (quote, collateral, event log) is one live
//! `kubetee.attestation` `GET /v1/attestation` response from `llm.kubetee.ai`
//! (2026-11-04, pod `litellm-5dcbc54579-7rm6g`) and the Intel collateral for
//! its quote. The **binding** is rebuilt as `kubetee.attestation.v2` around a
//! per-boot generated key (the quote's `report_data` is set to that key's
//! binding), since v2 is the only contract this proxy accepts. The end-to-end
//! tests serve that quote from a local TLS server whose certificate chains to
//! a test root and which signs the v2 key-possession proof with its own
//! per-boot key. [`FixtureChain`] is the only substitution on the hardware
//! path.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use dcap_qvl::policy::QuoteClaims;
use dcap_qvl::quote::{EnclaveReport, Report, TDReport10};
use dcap_qvl::tcb_info::TcbStatus;
use http_body_util::{Either, Full};
use hyper::service::service_fn;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::binding;
use super::evidence::{verify_attestation, Binding, BindingGuard, KeyPossession, Measurements};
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
const FIRST_EVENT: &[u8] = b"data: {\"choices\":[]}\n\n";
const SSE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\ndata: [DONE]\n\n";

/// The fixed DER `SubjectPublicKeyInfo` header for an uncompressed P-256 key
/// (RFC 5480 `id-ecPublicKey` + `prime256v1`), followed by the 65-byte SEC1
/// point. Total DER is 91 bytes.
const P256_SPKI_HEADER: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

fn payload() -> AttestationPayload {
    serde_json::from_slice(ATTESTATION).unwrap()
}

fn fixture_nonce() -> [u8; 32] {
    hex::decode(payload().nonce).unwrap().try_into().unwrap()
}

fn collateral() -> dcap_qvl::QuoteCollateralV3 {
    serde_json::from_slice(COLLATERAL).unwrap()
}

fn quote() -> Vec<u8> {
    STANDARD.decode(payload().quote.unwrap()).unwrap()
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
fn v2_payload(v2: &V2Binding, key: &PerBootKey, nonce: &str) -> AttestationPayload {
    let body = v2_body(v2, nonce, Some(key.possession(&v2.report_data)));
    serde_json::from_slice(&body).unwrap()
}

/// Verify `payload` against `nonce` and the recorded quote's real chain, with
/// the quote's `report_data` set to `v2`'s binding (the only substitution).
fn verify_with_v2(
    payload: &AttestationPayload,
    nonce: &str,
    v2: &V2Binding,
) -> Result<Measurements> {
    let mut claims = claims();
    td_mut(&mut claims).report_data = v2.report_data;
    verify_attestation(payload, nonce, &claims, FIXTURE_NOW, &binding_of(v2))
}

/// The `Attestation.measurements` field is the TEE-dispatched enum; the
/// fixtures are the recorded Intel TDX evidence, so every attested result is
/// the `Tdx` arm. Panic if that ever changes.
fn tdx(m: &TeeMeasurements) -> &Measurements {
    match m {
        TeeMeasurements::Tdx(t) => t,
        TeeMeasurements::Snp(_) => panic!("expected TDX measurements"),
    }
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
    let bound = BindingGuard::run(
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
    let binding =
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
fn the_model_list_is_narrowed_to_the_chat_image_and_video_models() {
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
        {"object": "model"},
    ]});
    let served = served_targets(&list);
    assert_eq!(
        served["data"],
        serde_json::json!([
            {"id": "moonshotai/kimi-k3.1-pro-tee", "object": "model"},
            {"id": "minimaxai/minimax-h3-image-tee", "object": "model"},
            {"id": "minimaxai/minimax-h3-tee", "object": "model"},
        ])
    );
    assert_eq!(
        served_targets(&serde_json::json!({}))["data"],
        serde_json::json!([])
    );
}

/// The `KubeTEE` gateway chat model gm sources; its id ends in `-tee`.
const GATEWAY_MODELS: [&str; 1] = ["moonshotai/kimi-k3.1-pro-tee"];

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
fn the_targets_are_exactly_the_gateway_chat_models() {
    assert_eq!(TARGETS.as_slice(), GATEWAY_MODELS.as_slice());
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
    let upstream = upstream_request(request).unwrap();
    assert!(upstream
        .headers()
        .keys()
        .all(|name| !name.as_str().starts_with("x-kubetee-")
            && !name.as_str().starts_with("x-litellm-")));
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
    /// The chat sends its first event, then nothing more.
    FirstEventOnly,
    /// The chat sends one event, then supplier and ordinary trailers.
    Trailed,
}

#[derive(Clone, Copy)]
enum Evidence {
    Genuine,
    Snp,
    SnpMissingInitData,
    Unavailable,
    /// A `key_possession` proof under a per-boot key the quote does not bind.
    OtherKey,
    /// A self-consistent binding whose keyset names the connection's serving
    /// key while the statement binds another per-boot key: a serving key
    /// held outside the guest. It also carries a legacy `tls_possession`.
    ForeignServingKey,
    /// The recorded pre-ACME SNP capture: genuine hardware evidence served
    /// under a TLS key that is not its quote-bound key.
    SnpPreCustody,
    /// The recorded response echoed under a nonce other than the one sent.
    Replayed,
    /// The recorded response without its `keyset` and `bindings`.
    Unbound,
    /// Headers and half the body, then nothing.
    Stalled,
}

struct Upstream {
    evidence: Evidence,
    chat: Chat,
    accepts: AtomicUsize,
    attestations: AtomicUsize,
    chats: AtomicUsize,
    model_lists: AtomicUsize,
    chat_headers: Mutex<Vec<HeaderMap>>,
    /// Every chat request body, as the gateway received it.
    chat_bodies: Mutex<Vec<Bytes>>,
    /// Every attestation request's query, headers and body length.
    attestation_requests: Mutex<Vec<(String, HeaderMap, usize)>>,
}

/// The per-boot key + v2 binding the local upstream serves for the test leaf
/// and the fixture nonce: one pair for the whole test, since the quote's
/// `report_data` and the possession signature must agree on it.
struct TestBinding {
    key: PerBootKey,
    v2: V2Binding,
    nonce: String,
}

/// The recorded quote's `report_data` is replaced — the one substitution — by
/// the value the served v2 statement derives, exactly as the hardware quote
/// binds whatever `report_data` the guest minted its binding into.
static TEST_BINDING: LazyLock<TestBinding> = LazyLock::new(|| {
    let key = PerBootKey::custody_with(&ECDSA_P256_SHA256_FIXED_SIGNING);
    let nonce = payload().nonce.clone();
    let v2 = v2_binding_with(&key, &nonce, CUSTODY_LEAF, TEST_KEYSET_NOT_AFTER, None);
    TestBinding { key, v2, nonce }
});

fn test_binding() -> &'static TestBinding {
    &TEST_BINDING
}

struct FixtureChain;

#[async_trait]
impl QuoteChain for FixtureChain {
    async fn verify(&self, quote: &[u8]) -> Result<(QuoteClaims, u64)> {
        let mut claims = tee_evidence::verify_signature_chain(quote, collateral(), FIXTURE_NOW)?;
        td_mut(&mut claims).report_data = test_binding().v2.report_data;
        Ok((claims, FIXTURE_NOW))
    }
}

fn attestation_body(evidence: Evidence) -> Vec<u8> {
    if matches!(evidence, Evidence::SnpPreCustody) {
        return SNP_PRE_CUSTODY_CAPTURE.to_vec();
    }
    if matches!(evidence, Evidence::Snp | Evidence::SnpMissingInitData) {
        // Served as captured; only `SnpMissingInitData` removes a field.
        let mut packet: Value = serde_json::from_slice(SNP_CAPTURE).unwrap();
        if matches!(evidence, Evidence::SnpMissingInitData) {
            packet["evidence"]
                .as_object_mut()
                .unwrap()
                .remove("vm_config");
        }
        return serde_json::to_vec(&packet).unwrap();
    }
    let served = test_binding();
    let nonce = match evidence {
        Evidence::Replayed => hex::encode([5_u8; 32]),
        _ => served.nonce.clone(),
    };
    // The possession proof is over the served binding's report_data (the same
    // one FixtureChain puts in the quote), so `Genuine` verifies end to end.
    let possession = match evidence {
        Evidence::OtherKey => Some(PerBootKey::es256().possession(&served.v2.report_data)),
        _ => Some(served.key.possession(&served.v2.report_data)),
    };
    let mut body: Value = if matches!(evidence, Evidence::ForeignServingKey) {
        let foreign = PerBootKey::es256();
        let v2 = v2_binding_with(
            &foreign,
            &served.nonce,
            CUSTODY_LEAF,
            TEST_KEYSET_NOT_AFTER,
            None,
        );
        let mut body: Value = serde_json::from_slice(&v2_body(
            &v2,
            &served.nonce,
            Some(foreign.possession(&v2.report_data)),
        ))
        .unwrap();
        body["tls_possession"] = serde_json::json!({
            "tls_signature": STANDARD.encode([7_u8; 64]),
            "tls_signature_alg": "ES256",
            "tls_signature_input": "sha256(nonce)",
            "tls_cert_sha256": hex::encode(Sha256::digest(CUSTODY_LEAF)),
        });
        body
    } else {
        serde_json::from_slice(&v2_body(&served.v2, &served.nonce, possession)).unwrap()
    };
    body["nonce"] = Value::from(nonce);
    if matches!(evidence, Evidence::Unbound) {
        let fields = body.as_object_mut().unwrap();
        fields.remove("keyset");
        fields.remove("bindings");
    }
    serde_json::to_vec(&body).unwrap()
}

type Reply = Response<Either<Full<Bytes>, Frames>>;

fn reply(status: u16, body: impl Into<Bytes>) -> Reply {
    Response::builder()
        .status(status)
        .body(Either::Left(Full::new(body.into())))
        .unwrap()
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

async fn chat_reply(chat: Chat) -> Option<Reply> {
    match chat {
        Chat::Unauthorized => return Some(reply(401, "{\"error\":\"unauthorized\"}")),
        Chat::Dropped => return None,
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
        Chat::Served | Chat::StalledModelList => {}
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
            Evidence::Stalled => stalled(&attestation_body(Evidence::Genuine)),
            evidence => reply(200, attestation_body(evidence)),
        });
    }
    if path == MODELS {
        upstream.model_lists.fetch_add(1, Ordering::SeqCst);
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
    upstream.chats.fetch_add(1, Ordering::SeqCst);
    let (parts, body) = request.into_parts();
    upstream.chat_headers.lock().unwrap().push(parts.headers);
    let body = body.collect().await.unwrap().to_bytes();
    upstream.chat_bodies.lock().unwrap().push(body);
    chat_reply(upstream.chat)
        .await
        .ok_or_else(|| std::io::Error::other("dropped"))
}

fn limits() -> Limits {
    Limits::default()
}

async fn serve(evidence: Evidence, chat: Chat, limits: Limits) -> (KubeteeVerifier, Arc<Upstream>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let upstream = Arc::new(Upstream {
        evidence,
        chat,
        accepts: AtomicUsize::new(0),
        attestations: AtomicUsize::new(0),
        chats: AtomicUsize::new(0),
        model_lists: AtomicUsize::new(0),
        chat_headers: Mutex::new(Vec::new()),
        chat_bodies: Mutex::new(Vec::new()),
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
                let service = service_fn(move |request| handle(Arc::clone(&state), request));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(TEST_ROOT.to_vec())).unwrap();
    let mut verifier = KubeteeVerifier::with_parts(
        roots,
        Some(address),
        Arc::new(FixtureChain),
        fixture_nonce,
        limits,
    );
    // The local upstream terminates TLS with the RSA test leaf; the binding
    // is checked against the P-256 leaf that carries the per-boot key.
    verifier.tls_binding_leaf = Some(CUSTODY_LEAF.to_vec());
    (verifier, upstream)
}

#[derive(Clone, Copy)]
enum SnpReference {
    Healthy,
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
fn snp_capture_clock() -> reference::Clock {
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

async fn serve_snp(policy: SnpReference, evidence: Evidence) -> (KubeteeVerifier, Arc<Upstream>) {
    let (mut verifier, upstream) = serve(evidence, Chat::Served, limits()).await;
    if matches!(evidence, Evidence::SnpPreCustody) {
        verifier.nonce = snp_pre_custody_nonce;
        verifier.tls_binding_leaf = Some(SNP_PRE_CUSTODY_LEAF.to_vec());
    } else {
        verifier.nonce = snp_nonce;
        verifier.tls_binding_leaf = Some(SNP_CAPTURE_LEAF.to_vec());
    }
    verifier.crls = Some(Arc::new(OfflineCrl));
    verifier.clock = snp_capture_clock();
    if !matches!(policy, SnpReference::Missing) {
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
            let packet: Value = serde_json::from_slice(SNP_CAPTURE).unwrap();
            let report = evidence_snp::verify_snp(
                &evidence_snp::parse_snp(&packet["evidence"]["snp"]).unwrap(),
                packet["evidence"]["quote_report_data"].as_str(),
                "2026-12-08T11:00:00Z".parse().unwrap(),
            )
            .unwrap();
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
        verifier.references = Some(
            reference::ReferenceCache::from_signed_snapshot_for_test(
                &snapshot,
                &key,
                snp_capture_clock(),
            )
            .unwrap(),
        );
    }
    (verifier, upstream)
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
    assert!(response.headers().keys().all(|name| {
        !name.as_str().starts_with("x-kubetee-") && !name.as_str().starts_with("x-litellm-")
    }));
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
    assert_eq!(query, format!("nonce={}", payload().nonce));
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
    assert_eq!(
        connection.expires_at,
        Some(TEST_KEYSET_NOT_AFTER.parse().unwrap())
    );
    connection.expires_at = Some(Utc::now() - chrono::Duration::seconds(1));
    verifier.pool.give_back(connection);
    assert_eq!(verifier.idle_connections(), 0);
    assert_eq!(round_trip(&verifier, TARGETS[0]).await.1, SSE.as_bytes());
    assert_eq!(counts(&upstream), (2, 2, 1));

    let mut connection = verifier.pool.take().unwrap();
    connection.expires_at = Some(Utc::now() - chrono::Duration::seconds(1));
    verifier.pool.give_back(connection);
    let request = Request::builder()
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
    let two = Limits {
        max_requests: 2,
        ..Limits::default()
    };
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Served, two).await;
    for _ in 0..3 {
        round_trip(&verifier, TARGETS[0]).await;
    }
    assert_eq!(counts(&upstream), (2, 2, 3));
}

#[tokio::test]
async fn the_idle_pool_is_capped() {
    let (verifier, upstream) = serve(Evidence::Genuine, Chat::Slow, limits()).await;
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
async fn a_serving_key_that_is_not_the_quote_bound_key_never_carries_a_chat() {
    // The keyset names the connection's key and a legacy tls_possession is
    // served, but neither substitutes for custody of the quote-bound key.
    let (verifier, upstream) = serve(Evidence::ForeignServingKey, Chat::Served, limits()).await;
    let error = verifier.forward(chat(TARGETS[0])).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("TLS key custody"),
        "{error:#}"
    );
    assert_eq!(counts(&upstream), (3, 3, 0));
}

#[tokio::test]
async fn a_connection_that_fails_attestation_never_carries_a_chat() {
    for (evidence, expected) in [
        (Evidence::Unavailable, "502"),
        (Evidence::OtherKey, "does not verify"),
        (Evidence::Replayed, "echoed a different nonce"),
        (Evidence::Unbound, "no kubetee.attestation.v2 binding"),
    ] {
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
    let (verifier, _) = serve(Evidence::Genuine, Chat::Unauthorized, limits()).await;
    let (status, body) = round_trip(&verifier, TARGETS[0]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, "{\"error\":\"unauthorized\"}".as_bytes());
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
    let keyless = Request::builder().uri(MODELS).body(Body::empty()).unwrap();
    let response = verifier.models(keyless).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    round_trip(&verifier, TARGETS[0]).await;
    assert_eq!(
        counts(&upstream),
        (1, 1, 1),
        "one attested connection serves all three"
    );
}

#[tokio::test]
async fn the_model_list_is_never_fetched_on_a_connection_that_failed_attestation() {
    let (verifier, upstream) = serve(Evidence::OtherKey, Chat::Served, limits()).await;
    let request = Request::builder().uri(MODELS).body(Body::empty()).unwrap();
    assert!(verifier.models(request).await.is_err());
    assert_eq!(counts(&upstream), (3, 3, 0));
    assert_eq!(upstream.model_lists.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn preflight_reports_the_attested_replica() {
    let (verifier, _) = serve(Evidence::Genuine, Chat::Served, limits()).await;
    let attested = verifier.preflight().await.unwrap();
    assert_eq!(attested.pod, "litellm-5dcbc54579-7rm6g");
    assert_eq!(tdx(&attested.measurements).rtmrs[3], [0; 48]);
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
async fn genuine_snp_without_a_release_pair_makes_no_forward_or_model_inference_call() {
    assert_snp_inference_refused(SnpReference::Nonmember, Evidence::Snp, "reference").await;
}

#[tokio::test]
async fn genuine_snp_revocation_wins_and_makes_no_forward_or_model_inference_call() {
    assert_snp_inference_refused(SnpReference::Revoked, Evidence::Snp, "reference").await;
}

#[tokio::test]
async fn genuine_snp_without_a_reference_or_initdata_makes_no_inference_call() {
    assert_snp_inference_refused(SnpReference::Missing, Evidence::Snp, "not configured").await;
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
    // This is deliberately not a full healthy proxy control: these tests do
    // not reach AMD, so the CRL fetcher is offline (`OfflineCrl`). Both real
    // entry paths still MUST refuse rather than skip CRL or use the synthetic
    // CA's collateral for AMD.
    assert_snp_inference_refused(SnpReference::Healthy, Evidence::Snp, "revocation").await;
}

/// A genuine SNP upstream that admission accepts: the capture, the signed
/// release document that lists it under `KubeTEE`'s pinned key, and AMD's CRL.
async fn serve_admitted_snp() -> (KubeteeVerifier, Arc<Upstream>) {
    let (mut verifier, upstream) = serve_snp(SnpReference::Missing, Evidence::Snp).await;
    verifier.crls = Some(Arc::new(RecordedCrl));
    verifier.references = Some(
        reference::ReferenceCache::from_signed_snapshot_for_test(
            SNP_CAPTURE_REFERENCE,
            &reference::pinned_verifying_key().unwrap(),
            snp_capture_clock(),
        )
        .unwrap(),
    );
    (verifier, upstream)
}

/// The same upstream under a synthetic document key, so the test can publish
/// later versions of the release document.
async fn serve_admitted_snp_with_updates() -> (KubeteeVerifier, Arc<Upstream>) {
    let (mut verifier, upstream) = serve_snp(SnpReference::Healthy, Evidence::Snp).await;
    verifier.crls = Some(Arc::new(RecordedCrl));
    (verifier, upstream)
}

/// Attest one SNP connection and pool it, as a served chat leaves it. The
/// capture's keyset deadline is a wall-clock date, so the pooled connection
/// keeps only its approval.
async fn pool_one_admitted_connection(verifier: &KubeteeVerifier) {
    let (connection, attestation, attested_at) = verifier.connect_and_attest().await.unwrap();
    let mut connection = KubeteeVerifier::attested(connection, &attestation, attested_at);
    assert!(connection.approval.is_some());
    connection.expires_at = None;
    assert!(verifier.pool.usable(&connection));
    verifier.pool.give_back(connection);
    assert_eq!(verifier.idle_connections(), 1);
}

/// The next version of the capture's release document, changed by `change`,
/// which is given the capture's chip id and measurement in hex.
fn next_capture_reference(change: impl FnOnce(&mut Value, &str, &str)) -> Vec<u8> {
    let packet: Value = serde_json::from_slice(SNP_CAPTURE).unwrap();
    let report = evidence_snp::verify_snp(
        &evidence_snp::parse_snp(&packet["evidence"]["snp"]).unwrap(),
        packet["evidence"]["quote_report_data"].as_str(),
        snp_capture_clock()(),
    )
    .unwrap();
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
        .as_ref()
        .unwrap()
        .publish_for_test(&next_capture_reference(change))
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
        .as_ref()
        .unwrap()
        .publish_for_test(&next_capture_reference(|document, _, _| {
            document["attestation"]["machine_identity"]["active"] = Vec::<Value>::new().into();
        }))
        .unwrap();
    response.into_body().collect().await.unwrap();
    assert_eq!(verifier.idle_connections(), 0);
    assert_eq!(counts(&upstream), (1, 1, 1));
}

#[tokio::test]
async fn an_admitted_snp_connection_yields_the_recorded_receipt() {
    let (verifier, _) = serve_admitted_snp().await;
    let attestation = verifier.preflight().await.unwrap();
    let receipt = attestation.replay.unwrap().to_json().unwrap();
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
    snp_receipt::verify(&serde_json::to_vec(receipt).unwrap())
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
    let replayed = snp_receipt::verify(SNP_RECEIPT).unwrap();
    let capture: Value = serde_json::from_slice(SNP_CAPTURE).unwrap();
    let report = evidence_snp::verify_snp(
        &evidence_snp::parse_snp(&capture["evidence"]["snp"]).unwrap(),
        capture["evidence"]["quote_report_data"].as_str(),
        snp_capture_clock()(),
    )
    .unwrap();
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
