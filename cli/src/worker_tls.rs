//! Certificate verification for worker data-plane connections.

use std::fmt;

use anyhow::{bail, Context as _, Result};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::WebPkiSupportedAlgorithms,
    pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime},
    DigitallySignedStruct, Error as RustlsError, SignatureScheme,
};
use x509_parser::{
    parse_x509_certificate,
    prelude::{FromDer, SubjectPublicKeyInfo},
};

const PHALA_RATLS_APP_ID_OID: &str = "1.3.6.1.4.1.62397.1.3";

/// A worker certificate pin based on its tracked app ID and registry KMS root keys.
#[derive(Clone)]
pub struct WorkerTlsPin {
    app_id: Vec<u8>,
    app_id_hex: String,
    root_spkis: Vec<Vec<u8>>,
    signature_algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for WorkerTlsPin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkerTlsPin")
            .field("app_id_hex", &self.app_id_hex)
            .field("root_count", &self.root_spkis.len())
            .finish_non_exhaustive()
    }
}

impl WorkerTlsPin {
    /// Create a pin for a CVM app ID and one or more registry KMS root SPKIs.
    ///
    /// The app ID and root SPKIs are supplied as hexadecimal strings. App ID matching is
    /// case-insensitive and ignores surrounding whitespace.
    ///
    /// # Errors
    /// Returns an error if the app ID is malformed, no roots are supplied, or a root is not a
    /// valid DER-encoded `SubjectPublicKeyInfo`.
    pub fn new(app_id_hex: &str, kms_root_spkis_hex: &[&str]) -> Result<Self> {
        let trimmed_app_id = app_id_hex.trim();
        if trimmed_app_id.len() != 40
            || !trimmed_app_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("worker app_id must be exactly 40 hexadecimal characters");
        }
        if kms_root_spkis_hex.is_empty() {
            bail!("at least one registry KMS root SPKI is required");
        }

        let app_id = hex::decode(trimmed_app_id).context("decode worker app_id hexadecimal")?;
        let mut root_spkis = Vec::with_capacity(kms_root_spkis_hex.len());
        for (index, encoded) in kms_root_spkis_hex.iter().enumerate() {
            root_spkis.push(parse_root_spki(encoded, index)?);
        }

        let signature_algorithms =
            rustls::crypto::ring::default_provider().signature_verification_algorithms;
        Ok(Self {
            app_id,
            app_id_hex: trimmed_app_id.to_ascii_lowercase(),
            root_spkis,
            signature_algorithms,
        })
    }

    fn verify_worker_certificate(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), RustlsError> {
        let leaf = parse_certificate(end_entity.as_ref(), "worker leaf")?;
        require_server_auth(&leaf)?;
        let app_ca_der = intermediates
            .first()
            .ok_or_else(|| tls_error("worker certificate chain does not include an App CA"))?;
        let app_ca = parse_certificate(app_ca_der.as_ref(), "worker App CA")?;
        require_app_ca(&app_ca)?;
        require_app_id(&app_ca, &self.app_id, &self.app_id_hex)?;

        let issuer = der_tlv_contents(app_ca.issuer.as_raw(), 0x30)
            .ok_or_else(|| tls_error("worker App CA issuer name is not valid DER"))?;
        let anchors = self.trust_anchors(issuer)?;
        let parsed_leaf = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|error| tls_error(format!("worker leaf certificate is malformed: {error}")))?;
        let app_ca_bytes = app_ca_der.as_ref();
        let require_app_ca_path = |path: &webpki::VerifiedPath<'_>| {
            if path
                .intermediate_certificates()
                .any(|certificate| certificate.der().as_ref() == app_ca_bytes)
            {
                Ok(())
            } else {
                Err(webpki::Error::UnknownIssuer)
            }
        };
        parsed_leaf
            .verify_for_usage(
                self.signature_algorithms.all,
                &anchors,
                intermediates,
                now,
                webpki::KeyUsage::server_auth(),
                None,
                Some(&require_app_ca_path),
            )
            .map(|_| ())
            .map_err(map_webpki_error)
    }

    fn trust_anchors<'a>(&'a self, issuer: &'a [u8]) -> Result<Vec<TrustAnchor<'a>>, RustlsError> {
        self.root_spkis
            .iter()
            .map(|spki| {
                let contents = der_tlv_contents(spki, 0x30)
                    .ok_or_else(|| tls_error("registry KMS root SPKI is not valid DER"))?;
                Ok(TrustAnchor {
                    subject: issuer.into(),
                    subject_public_key_info: contents.into(),
                    name_constraints: None,
                })
            })
            .collect()
    }
}

impl ServerCertVerifier for WorkerTlsPin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        self.verify_worker_certificate(end_entity, intermediates, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.signature_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.signature_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signature_algorithms
            .mapping
            .iter()
            .map(|(scheme, _)| *scheme)
            .collect()
    }
}

fn parse_root_spki(encoded: &str, index: usize) -> Result<Vec<u8>> {
    let label = format!("registry KMS root SPKI #{}", index + 1);
    let decoded = hex::decode(encoded.trim()).with_context(|| format!("{label} is not hex"))?;
    let (remaining, spki) = SubjectPublicKeyInfo::from_der(&decoded)
        .map_err(|_| anyhow::anyhow!("{label} is not a valid DER SubjectPublicKeyInfo"))?;
    if !remaining.is_empty() || der_tlv_contents(&decoded, 0x30).is_none() {
        bail!("{label} is not a complete DER SubjectPublicKeyInfo");
    }
    spki.parsed()
        .with_context(|| format!("{label} has an invalid public key"))?;
    Ok(decoded)
}

fn parse_certificate<'a>(
    der: &'a [u8],
    label: &str,
) -> Result<x509_parser::certificate::X509Certificate<'a>, RustlsError> {
    let (remaining, certificate) = parse_x509_certificate(der)
        .map_err(|_| tls_error(format!("{label} certificate is malformed")))?;
    if !remaining.is_empty() {
        return Err(tls_error(format!("{label} certificate has trailing data")));
    }
    Ok(certificate)
}

fn require_server_auth(
    certificate: &x509_parser::certificate::X509Certificate<'_>,
) -> Result<(), RustlsError> {
    let usage = certificate
        .extended_key_usage()
        .map_err(|_| tls_error("worker certificate has a malformed EKU extension"))?;
    if usage.is_some_and(|extension| extension.value.server_auth) {
        Ok(())
    } else {
        Err(tls_error(
            "worker certificate does not include the serverAuth EKU",
        ))
    }
}

fn require_app_ca(
    certificate: &x509_parser::certificate::X509Certificate<'_>,
) -> Result<(), RustlsError> {
    let constraints = certificate
        .basic_constraints()
        .map_err(|_| tls_error("worker App CA has malformed basic constraints"))?;
    if constraints.is_some_and(|extension| extension.value.ca) {
        Ok(())
    } else {
        Err(tls_error(
            "worker certificate chain does not include an App CA",
        ))
    }
}

fn require_app_id(
    certificate: &x509_parser::certificate::X509Certificate<'_>,
    expected: &[u8],
    expected_hex: &str,
) -> Result<(), RustlsError> {
    let Some(app_id) = app_id_extension(certificate)? else {
        return Err(tls_error(format!(
            "worker App CA does not carry PHALA_RATLS_APP_ID for CVM app_id {expected_hex}"
        )));
    };
    if app_id == expected {
        Ok(())
    } else {
        Err(tls_error(format!(
            "worker certificate is not issued for CVM app_id {expected_hex}"
        )))
    }
}

fn app_id_extension<'a>(
    certificate: &x509_parser::certificate::X509Certificate<'a>,
) -> Result<Option<&'a [u8]>, RustlsError> {
    let mut app_id = None;
    for extension in certificate.extensions() {
        if extension.oid.to_id_string() == PHALA_RATLS_APP_ID_OID {
            if app_id.is_some() {
                return Err(tls_error(
                    "worker App CA has duplicate PHALA_RATLS_APP_ID values",
                ));
            }
            app_id = Some(
                der_tlv_contents(extension.value, 0x04)
                    .ok_or_else(|| tls_error("worker App CA has a malformed app ID value"))?,
            );
        }
    }
    Ok(app_id)
}

fn der_tlv_contents(encoded: &[u8], tag: u8) -> Option<&[u8]> {
    if encoded.first().copied() != Some(tag) {
        return None;
    }
    let (length, contents_start) = der_length(encoded, 1)?;
    let contents_end = contents_start.checked_add(length)?;
    if contents_end != encoded.len() {
        return None;
    }
    encoded.get(contents_start..contents_end)
}

fn der_length(encoded: &[u8], offset: usize) -> Option<(usize, usize)> {
    let first = *encoded.get(offset)?;
    if first & 0x80 == 0 {
        return Some((usize::from(first), offset + 1));
    }
    let length_octets = usize::from(first & 0x7f);
    if length_octets == 0 || length_octets > std::mem::size_of::<usize>() {
        return None;
    }
    let start = offset.checked_add(1)?;
    let end = start.checked_add(length_octets)?;
    let bytes = encoded.get(start..end)?;
    if bytes.first().copied() == Some(0) {
        return None;
    }
    let mut length = 0_usize;
    for byte in bytes {
        length = length.checked_mul(256)?.checked_add(usize::from(*byte))?;
    }
    if length < 128 {
        return None;
    }
    Some((length, end))
}

fn map_webpki_error(error: webpki::Error) -> RustlsError {
    match error {
        webpki::Error::UnknownIssuer => {
            tls_error("worker certificate does not chain to a registry KMS root")
        }
        webpki::Error::CertExpired { .. } => tls_error("worker certificate is expired"),
        webpki::Error::CertNotValidYet { .. } => tls_error("worker certificate is not yet valid"),
        webpki::Error::RequiredEkuNotFoundContext(_) | webpki::Error::EmptyEkuExtension => {
            tls_error("worker certificate is not valid for server authentication")
        }
        other => tls_error(format!(
            "worker certificate chain verification failed: {other}"
        )),
    }
}

fn tls_error(message: impl Into<String>) -> RustlsError {
    RustlsError::General(message.into())
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test certificate fixtures fail fast when generation is invalid"
)]
pub(crate) mod test_support {
    use std::{net::SocketAddr, sync::Arc};

    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
        ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
        sync::oneshot,
    };
    use tokio_rustls::TlsAcceptor;

    #[derive(Clone, Copy)]
    #[expect(
        clippy::struct_excessive_bools,
        reason = "fixture switches independently exercise certificate properties"
    )]
    pub(crate) struct ChainOptions {
        pub(crate) app_ca_app_id: bool,
        pub(crate) leaf_app_id: bool,
        pub(crate) leaf_server_auth: bool,
        pub(crate) direct_leaf: bool,
        pub(crate) malformed_app_id: bool,
        /// Sign the leaf with a second App CA that has no app id, and present
        /// the App CA that does carry the app id first, outside the leaf's path.
        pub(crate) leaf_from_other_app_ca: bool,
    }

    impl Default for ChainOptions {
        fn default() -> Self {
            Self {
                app_ca_app_id: true,
                leaf_app_id: false,
                leaf_server_auth: true,
                direct_leaf: false,
                malformed_app_id: false,
                leaf_from_other_app_ca: false,
            }
        }
    }

    pub(crate) struct TestChain {
        pub(crate) app_id_hex: String,
        pub(crate) root_spki_hex: String,
        pub(crate) certificates: Vec<CertificateDer<'static>>,
        pub(crate) private_key: PrivateKeyDer<'static>,
    }

    pub(crate) fn generate_chain(app_id: [u8; 20], options: ChainOptions) -> TestChain {
        let root_key = test_key();
        let root_params = ca_params("Dstack KMS CA", 1);
        let root_cert = root_params
            .self_signed(&root_key)
            .expect("generate KMS root certificate");
        let root_issuer = Issuer::from_params(&root_params, &root_key);

        let app_key = test_key();
        let mut app_params = ca_params("Dstack App CA", 0);
        if options.app_ca_app_id {
            app_params
                .custom_extensions
                .push(app_id_extension(app_id, options.malformed_app_id));
        }
        let app_cert = app_params
            .signed_by(&app_key, &root_issuer)
            .expect("generate App CA certificate");
        let app_issuer = Issuer::from_params(&app_params, &app_key);

        let leaf_key = test_key();
        let mut leaf_params = leaf_params(options.leaf_server_auth);
        if options.leaf_app_id {
            leaf_params
                .custom_extensions
                .push(app_id_extension(app_id, false));
        }
        let other_app_key = test_key();
        let other_app_params = ca_params("Dstack App CA", 0);
        let other_app_cert = other_app_params
            .signed_by(&other_app_key, &root_issuer)
            .expect("generate second App CA certificate");
        let other_app_issuer = Issuer::from_params(&other_app_params, &other_app_key);
        let issuer = if options.direct_leaf {
            &root_issuer
        } else if options.leaf_from_other_app_ca {
            &other_app_issuer
        } else {
            &app_issuer
        };
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, issuer)
            .expect("generate worker leaf certificate");

        let mut certificates = vec![CertificateDer::from(leaf_cert.der().to_vec())];
        if !options.direct_leaf {
            certificates.push(CertificateDer::from(app_cert.der().to_vec()));
        }
        if options.leaf_from_other_app_ca {
            certificates.push(CertificateDer::from(other_app_cert.der().to_vec()));
        }
        certificates.push(CertificateDer::from(root_cert.der().to_vec()));
        TestChain {
            app_id_hex: hex::encode(app_id),
            root_spki_hex: hex::encode(root_key.subject_public_key_info()),
            certificates,
            private_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        }
    }

    pub(crate) async fn spawn_tls_server(
        certificates: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> (SocketAddr, oneshot::Receiver<Vec<u8>>) {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("select TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(certificates, private_key)
            .expect("build TLS server config");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral TLS port");
        let address = listener.local_addr().expect("read TLS listener address");
        let (sender, receiver) = oneshot::channel();

        tokio::spawn(async move {
            let received = match listener.accept().await {
                Ok((stream, _)) => match acceptor.accept(stream).await {
                    Ok(mut tls) => read_http_request(&mut tls).await,
                    Err(_) => Vec::new(),
                },
                Err(_) => Vec::new(),
            };
            let _ = sender.send(received);
        });
        (address, receiver)
    }

    async fn read_http_request<T>(tls: &mut T) -> Vec<u8>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut received = Vec::new();
        let mut chunk = [0_u8; 2048];
        loop {
            let count = match tls.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(count) => count,
            };
            received.extend_from_slice(&chunk[..count]);
            if request_is_complete(&received) {
                let response =
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
                let _ = tls.write_all(response).await;
                let _ = tls.shutdown().await;
                break;
            }
        }
        received
    }

    fn request_is_complete(request: &[u8]) -> bool {
        let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n") else {
            return false;
        };
        let headers = String::from_utf8_lossy(&request[..header_end]);
        let content_length = headers.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        });
        let body_length = content_length.unwrap_or_default();
        request.len() >= header_end.saturating_add(4).saturating_add(body_length)
    }

    fn test_key() -> KeyPair {
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate P-256 key")
    }

    fn ca_params(common_name: &str, path_len: u8) -> CertificateParams {
        let mut params = named_params(common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
    }

    fn leaf_params(server_auth: bool) -> CertificateParams {
        let mut params = named_params("gm-miner-ratls/gm-miner");
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        if server_auth {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        }
        params
    }

    fn named_params(common_name: &str) -> CertificateParams {
        let mut params = CertificateParams::default();
        let mut name = DistinguishedName::new();
        name.push(DnType::OrganizationName, "Dstack");
        name.push(DnType::CommonName, common_name);
        params.distinguished_name = name;
        params
    }

    fn app_id_extension(app_id: [u8; 20], malformed: bool) -> CustomExtension {
        let content = if malformed {
            vec![0x04, 0x81]
        } else {
            let mut value = vec![0x04, 0x14];
            value.extend_from_slice(&app_id);
            value
        };
        CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 62397, 1, 3], content)
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test assertions intentionally panic on unexpected values"
)]
mod tests {
    use std::time::Duration;

    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use rustls::{
        client::danger::{ServerCertVerified, ServerCertVerifier as _},
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    };

    use super::{test_support::*, WorkerTlsPin};

    const LIVE_APP_ID: &str = "48b7e03a5e37f9356d116102d74c84ebf2d21277";
    const LIVE_ROOT_SPKI: &str = "3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee";
    const TEST_APP_ID: [u8; 20] = [0x42; 20];

    #[test]
    fn verifies_the_live_dstack_chain_with_or_without_the_root_certificate() {
        let certs = live_fixture_certificates();
        let pin = WorkerTlsPin::new(LIVE_APP_ID, &[LIVE_ROOT_SPKI]).expect("build live pin");
        let name = ServerName::try_from("worker.example.invalid").expect("server name");
        let now = unix_time(2026, 12, 10);

        pin.verify_server_cert(&certs[0], &certs[1..], &name, &[], now)
            .expect("live chain includes its root");
        pin.verify_server_cert(&certs[0], &certs[1..2], &name, &[], now)
            .expect("live chain verifies when the root is omitted");
    }

    #[test]
    fn rejects_a_different_app_id_root_and_expired_live_leaf() {
        let certs = live_fixture_certificates();
        let name = ServerName::try_from("worker.example.invalid").expect("server name");
        let now = unix_time(2026, 12, 10);
        let wrong_app = WorkerTlsPin::new(&"11".repeat(20), &[LIVE_ROOT_SPKI])
            .expect("build different app pin");
        assert!(wrong_app
            .verify_server_cert(&certs[0], &certs[1..], &name, &[], now)
            .is_err());

        let other_root = generate_chain(TEST_APP_ID, ChainOptions::default());
        let wrong_root = WorkerTlsPin::new(LIVE_APP_ID, &[&other_root.root_spki_hex])
            .expect("build different root pin");
        assert!(wrong_root
            .verify_server_cert(&certs[0], &certs[1..], &name, &[], now)
            .is_err());

        let live_pin = WorkerTlsPin::new(LIVE_APP_ID, &[LIVE_ROOT_SPKI]).expect("build live pin");
        assert!(live_pin
            .verify_server_cert(&certs[0], &certs[1..], &name, &[], unix_time(2037, 1, 1),)
            .is_err());
    }

    #[test]
    fn accepts_generated_app_ca_chain_and_rejects_invalid_chain_shapes() {
        let chain = generate_chain(TEST_APP_ID, ChainOptions::default());
        let pin = pin_for(&chain);
        verify_generated(&pin, &chain, unix_time(2026, 12, 10))
            .expect("generated App CA chain verifies");

        let cases = [
            ChainOptions {
                app_ca_app_id: false,
                ..ChainOptions::default()
            },
            ChainOptions {
                direct_leaf: true,
                ..ChainOptions::default()
            },
            ChainOptions {
                app_ca_app_id: false,
                leaf_app_id: true,
                ..ChainOptions::default()
            },
            ChainOptions {
                leaf_server_auth: false,
                ..ChainOptions::default()
            },
            ChainOptions {
                malformed_app_id: true,
                ..ChainOptions::default()
            },
        ];
        for options in cases {
            let invalid = generate_chain(TEST_APP_ID, options);
            assert!(
                verify_generated(&pin_for(&invalid), &invalid, unix_time(2026, 12, 10)).is_err()
            );
        }
    }

    /// The App CA whose app id is checked must be the one the leaf actually
    /// chains through. Here it is presented first and carries the right app
    /// id, but the leaf is signed by a second App CA without one; both chain
    /// to the pinned root. Calibrated: this chain verifies if the
    /// verified-path check is removed.
    #[test]
    fn rejects_an_app_id_carried_by_an_app_ca_outside_the_leafs_path() {
        let chain = generate_chain(
            TEST_APP_ID,
            ChainOptions {
                leaf_from_other_app_ca: true,
                ..ChainOptions::default()
            },
        );
        verify_generated(&pin_for(&chain), &chain, unix_time(2026, 12, 10))
            .expect_err("the app id must be on the leaf's own issuer");
    }

    #[test]
    fn rejects_malformed_pin_inputs() {
        let root = generate_chain(TEST_APP_ID, ChainOptions::default()).root_spki_hex;
        let roots = [root.as_str()];
        for app_id in ["a".repeat(39), "a".repeat(41), "g".repeat(40)] {
            assert!(WorkerTlsPin::new(&app_id, &roots).is_err());
        }
        assert!(WorkerTlsPin::new(&"42".repeat(20), &["abcd"]).is_err());
        assert!(WorkerTlsPin::new(&"42".repeat(20), &[]).is_err());
    }

    #[tokio::test]
    async fn verified_client_sends_the_secret_only_after_a_matching_tls_handshake() {
        let chain = generate_chain(TEST_APP_ID, ChainOptions::default());
        let pin = pin_for(&chain);
        let (address, received) = spawn_tls_server(chain.certificates, chain.private_key).await;
        let client = crate::client::build_data_plane_probe_client(&pin)
            .expect("build verified worker client");
        let response = client
            .post(format!("https://{address}/probe"))
            .header("x-gm-node-key", "s3cret")
            .body("probe")
            .send()
            .await
            .expect("matching worker chain connects");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let request = received.await.expect("TLS server reports received bytes");
        assert!(request.windows(6).any(|part| part == b"s3cret"));
    }

    #[tokio::test]
    async fn rejected_app_id_and_self_signed_servers_receive_no_application_data() {
        let chain = generate_chain(TEST_APP_ID, ChainOptions::default());
        let wrong_pin = WorkerTlsPin::new(&"43".repeat(20), &[&chain.root_spki_hex])
            .expect("build non-matching app pin");
        let (address, received) = spawn_tls_server(chain.certificates, chain.private_key).await;
        let client = crate::client::build_data_plane_probe_client(&wrong_pin)
            .expect("build client with non-matching pin");
        let error = client
            .post(format!("https://{address}/probe"))
            .header("x-gm-node-key", "s3cret")
            .body("probe")
            .send()
            .await
            .expect_err("a different app ID is rejected");
        assert!(error.is_connect());
        assert_eq!(
            received.await.expect("TLS server reports received bytes"),
            Vec::<u8>::new()
        );

        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(["127.0.0.1".to_owned()])
                .expect("generate self-signed certificate");
        let self_signed = vec![CertificateDer::from(cert.der().to_vec())];
        let private_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
        let (address, received) = spawn_tls_server(self_signed, private_key).await;
        let pin =
            WorkerTlsPin::new(&"42".repeat(20), &[LIVE_ROOT_SPKI]).expect("build registry pin");
        let client = crate::client::build_data_plane_probe_client(&pin)
            .expect("build verified worker client");
        let error = client
            .post(format!("https://{address}/probe"))
            .header("x-gm-node-key", "s3cret")
            .body("probe")
            .send()
            .await
            .expect_err("a self-signed certificate is rejected");
        assert!(error.is_connect());
        assert_eq!(
            received.await.expect("TLS server reports received bytes"),
            Vec::<u8>::new()
        );
    }

    #[tokio::test]
    async fn verified_client_refuses_plain_http_urls() {
        let pin =
            WorkerTlsPin::new(&"42".repeat(20), &[LIVE_ROOT_SPKI]).expect("build registry pin");
        let client = crate::client::build_data_plane_probe_client(&pin)
            .expect("build verified worker client");
        let error = client
            .get("http://127.0.0.1:1/probe")
            .send()
            .await
            .expect_err("plain HTTP is refused");
        assert!(error.is_builder());
    }

    fn verify_generated(
        pin: &WorkerTlsPin,
        chain: &TestChain,
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let name = ServerName::try_from("worker.example.invalid").expect("server name");
        pin.verify_server_cert(
            &chain.certificates[0],
            &chain.certificates[1..],
            &name,
            &[],
            now,
        )
    }

    fn pin_for(chain: &TestChain) -> WorkerTlsPin {
        WorkerTlsPin::new(&chain.app_id_hex, &[&chain.root_spki_hex]).expect("build test pin")
    }

    fn live_fixture_certificates() -> Vec<CertificateDer<'static>> {
        let mut remaining =
            include_bytes!("../tests/fixtures/live-dstack-065-ratls-chain.pem").as_slice();
        let mut certificates = Vec::new();
        while !remaining.is_empty() {
            let (rest, pem) = x509_parser::pem::parse_x509_pem(remaining)
                .expect("parse live fixture PEM certificate");
            certificates.push(CertificateDer::from(pem.contents));
            remaining = rest;
        }
        certificates
    }

    fn unix_time(year: i32, month: u32, day: u32) -> UnixTime {
        let date = chrono::NaiveDate::from_ymd_opt(year, month, day).expect("test date");
        let timestamp = date
            .and_hms_opt(0, 0, 0)
            .expect("test time")
            .and_utc()
            .timestamp();
        UnixTime::since_unix_epoch(Duration::from_secs(timestamp.cast_unsigned()))
    }
}
