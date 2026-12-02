//! Signed `KubeTEE` SNP release-measurement membership.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::StreamExt as _;
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use tracing::warn;

/// The authenticated `KubeTEE` release-measurement document.
pub const DOCUMENT_URL: &str = "https://kubetee.ai/.well-known/tee-measurements.json";
/// HTTPS-only test/operator override for the document location, not for trust.
pub const DOCUMENT_URL_ENV: &str = "KUBETEE_TEE_MEASUREMENTS_URL";
const PUBLIC_SIGNING_KEY: &str = "FekS2fBdTq91Xe6IIUoGWot_ig7uybpX9vhO5WN_1Wc";
const MAX_DOCUMENT_BYTES: usize = 2 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const REFRESH_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReferenceMeasurement {
    measurement: [u8; 48],
    host_data: [u8; 32],
}

#[derive(Debug)]
struct AuthenticatedDocument {
    version: u64,
    canonical: Vec<u8>,
    measurements: std::collections::BTreeSet<ReferenceMeasurement>,
}

impl AuthenticatedDocument {
    fn parse(bytes: &[u8], verifying_key: &VerifyingKey) -> Result<Self> {
        let mut document = crate::strict_json::parse_unique_json(bytes)
            .context("parse KubeTEE measurement document as duplicate-free JSON")?;
        let canonical = authenticated_canonical(&mut document, verifying_key)?;
        let version = document
            .get("version")
            .and_then(Value::as_u64)
            .context("KubeTEE measurement document has no integer version")?;
        ensure!(
            version > 0,
            "KubeTEE measurement document version must be positive"
        );
        let mut measurements = std::collections::BTreeSet::new();
        if let Some(entries) = document.get("release_measurements") {
            let entries = entries
                .as_array()
                .context("KubeTEE release_measurements is not an array")?;
            ensure!(!entries.is_empty(), "KubeTEE release_measurements is empty");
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
                measurements.insert(ReferenceMeasurement {
                    measurement: decode_hex(entry.get("measurement"), "measurement")?,
                    host_data: decode_hex(entry.get("host_data"), "host_data")?,
                });
            }
        } else {
            let snp = document
                .get("snp")
                .context("KubeTEE measurement document has neither release_measurements nor snp")?;
            let launch = snp
                .get("launch_measurement")
                .and_then(|launch| launch.get("sha384"));
            let measurement = decode_hex(launch, "measurement")?;
            let host_data = snp
                .get("host_data")
                .and_then(|host| host.get("sha384_uncompressed_initdata_toml_prefix32"));
            measurements.insert(ReferenceMeasurement {
                measurement,
                host_data: decode_hex(host_data, "host_data")?,
            });
            if let Some(previous) = document.get("previous").filter(|value| !value.is_null()) {
                let host_data = previous
                    .get("host_data")
                    .and_then(|host| host.get("sha384_uncompressed_initdata_toml_prefix32"))
                    .context("previous release has no host_data prefix32")?;
                measurements.insert(ReferenceMeasurement {
                    measurement,
                    host_data: decode_hex(Some(host_data), "previous host_data")?,
                });
            }
        }
        Ok(Self {
            version,
            canonical,
            measurements,
        })
    }

    fn contains(&self, measurement: &[u8; 48], host_data: &[u8; 32]) -> bool {
        let measurements = &self.measurements;
        let key = ReferenceMeasurement {
            measurement: *measurement,
            host_data: *host_data,
        };
        measurements.contains(&key)
    }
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
        value.len() == N * 2 && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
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

fn pinned_verifying_key() -> Result<VerifyingKey> {
    let key = URL_SAFE_NO_PAD
        .decode(PUBLIC_SIGNING_KEY)
        .context("decode pinned KubeTEE measurement signing key")?;
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| anyhow::anyhow!("pinned KubeTEE measurement signing key is not 32 bytes"))?;
    VerifyingKey::from_bytes(&key).context("parse pinned KubeTEE measurement signing key")
}

struct ReferenceInner {
    document: RwLock<Option<AuthenticatedDocument>>,
    refresh: Mutex<()>,
    refresh_generation: AtomicU64,
    fetcher: Arc<dyn DocumentFetch>,
    verifying_key: VerifyingKey,
}

/// The last authenticated document, with all network refreshes flown through
/// one lock. There is deliberately no unsigned or verification-disable path.
#[derive(Clone)]
pub struct ReferenceCache {
    inner: Arc<ReferenceInner>,
}

impl ReferenceCache {
    /// Build the production cache from the pinned signer and HTTPS document.
    /// The first refresh starts immediately when called in a Tokio runtime;
    /// first use also refreshes synchronously, so background startup is not a
    /// trust or availability dependency.
    ///
    /// # Errors
    /// Returns an error when the URL override is invalid or insecure, or when
    /// the TLS 1.3 client or pinned signing key cannot be constructed.
    pub fn production() -> Result<Self> {
        let url = match std::env::var(DOCUMENT_URL_ENV) {
            Ok(url) => url,
            Err(std::env::VarError::NotPresent) => DOCUMENT_URL.to_owned(),
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("{DOCUMENT_URL_ENV} is not valid Unicode")
            }
        };
        let cache = Self::with_fetcher(
            Arc::new(HttpsDocumentFetch::new(&url)?),
            pinned_verifying_key()?,
        );
        cache.spawn_refresh();
        Ok(cache)
    }

    fn with_fetcher(fetcher: Arc<dyn DocumentFetch>, verifying_key: VerifyingKey) -> Self {
        Self {
            inner: Arc::new(ReferenceInner {
                document: RwLock::new(None),
                refresh: Mutex::new(()),
                refresh_generation: AtomicU64::new(0),
                fetcher,
                verifying_key,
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
                let cache = ReferenceCache { inner };
                if let Err(error) = cache.refresh().await {
                    warn!(
                        error = %format!("{error:#}"),
                        "KubeTEE measurement refresh failed; retaining last known good document"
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
            let bytes = self.inner.fetcher.fetch().await?;
            let candidate = AuthenticatedDocument::parse(&bytes, &self.inner.verifying_key)?;
            let mut current = self.inner.document.write().await;
            if let Some(current) = current.as_ref() {
                if current.canonical == candidate.canonical {
                    return Ok(());
                }
                ensure!(
                    candidate.version > current.version,
                    "KubeTEE measurement document version {} does not advance cached version {}",
                    candidate.version,
                    current.version
                );
            }
            *current = Some(candidate);
            Ok(())
        }
        .await;
        self.inner
            .refresh_generation
            .fetch_add(1, AtomicOrdering::Release);
        result
    }

    async fn contains(&self, measurement: &[u8; 48], host_data: &[u8; 32]) -> bool {
        self.inner
            .document
            .read()
            .await
            .as_ref()
            .is_some_and(|document| document.contains(measurement, host_data))
    }

    /// Admit only an exact pair present in the authenticated cache. A miss
    /// performs an immediate refresh before deciding.
    ///
    /// # Errors
    /// Returns an error when no authenticated document can be loaded, when the
    /// synchronized refresh fails, or when the exact pair is absent afterward.
    pub async fn ensure_member(&self, measurement: &[u8; 48], host_data: &[u8; 32]) -> Result<()> {
        if self.contains(measurement, host_data).await {
            return Ok(());
        }
        let generation = self.inner.refresh_generation.load(AtomicOrdering::Acquire);
        let _refresh = self.inner.refresh.lock().await;
        if self.contains(measurement, host_data).await {
            return Ok(());
        }
        if self.inner.refresh_generation.load(AtomicOrdering::Acquire) == generation {
            self.refresh_locked().await?;
        }
        ensure!(
            self.contains(measurement, host_data).await,
            "SNP measurement and host_data are not in KubeTEE's signed release allowlist"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "test fixtures intentionally fail hard on malformed local values"
    )]

    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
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
        let document = signed_document(serde_json::json!({
            "version": 7,
            "release_measurements": [release(measurement, host_data)],
        }));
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
        let document = signed_document(serde_json::json!({
            "version": 8,
            "release_measurements": [release([0xe2; 48], host_data)],
        }));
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
        let first = signed_document(serde_json::json!({
            "version": 1,
            "release_measurements": [release(old_measurement, host_data)],
        }));
        let second = signed_document(serde_json::json!({
            "version": 2,
            "release_measurements": [
                release(old_measurement, host_data),
                release(new_measurement, host_data),
            ],
        }));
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
        let document = signed_document(serde_json::json!({
            "version": 12,
            "release_measurements": [release(measurement, host_data)],
        }));
        let fetcher = QueueFetch::new(vec![Ok(document.clone()), Ok(document)]);
        let cache = ReferenceCache::with_fetcher(fetcher, signing_key().verifying_key());

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        cache.refresh().await.unwrap();
        cache.ensure_member(&measurement, &host_data).await.unwrap();
    }

    #[tokio::test]
    async fn a_malformed_new_document_preserves_the_last_known_good_allowlist() {
        let measurement = [0x81; 48];
        let host_data = [0x91; 32];
        let first = signed_document(serde_json::json!({
            "version": 1,
            "release_measurements": [release(measurement, host_data)],
        }));
        let mut malformed_entry = release([0x82; 48], [0x92; 32]);
        malformed_entry["measurement"] = serde_json::Value::from("00");
        let malformed = signed_document(serde_json::json!({
            "version": 2,
            "release_measurements": [malformed_entry],
        }));
        let fetcher = QueueFetch::new(vec![Ok(first), Ok(malformed)]);
        let cache = ReferenceCache::with_fetcher(fetcher.clone(), signing_key().verifying_key());

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        let error = cache.refresh().await.unwrap_err();
        assert!(format!("{error:#}").contains("96 hexadecimal"), "{error:#}");
        cache.ensure_member(&measurement, &host_data).await.unwrap();
        assert_eq!(
            fetcher.calls(),
            2,
            "a cached hit fetched nothing after the bad document"
        );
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
        let document = signed_document(serde_json::json!({
            "version": 2,
            "status": "current-and-future-labels-are-not-admission-input",
            "release_measurements": [previous, upcoming],
        }));

        let parsed =
            AuthenticatedDocument::parse(&document, &signing_key().verifying_key()).unwrap();
        assert!(parsed.contains(&first_measurement, &host_data));
        assert!(parsed.contains(&second_measurement, &host_data));
        assert!(!parsed.contains(&first_measurement, &[0x06; 32]));
        assert!(!parsed.contains(&second_measurement, &[0x06; 32]));
    }

    #[tokio::test]
    async fn equal_or_lower_versions_cannot_replace_the_allowlist() {
        let measurement = [0x13; 48];
        let other_measurement = [0x14; 48];
        let host_data = [0x15; 32];
        let first = signed_document(serde_json::json!({
            "version": 4,
            "release_measurements": [release(measurement, host_data)],
        }));
        let equal = signed_document(serde_json::json!({
            "version": 4,
            "release_measurements": [release(other_measurement, host_data)],
        }));
        let older = signed_document(serde_json::json!({
            "version": 3,
            "release_measurements": [release(other_measurement, host_data)],
        }));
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
        let first = signed_document(serde_json::json!({
            "version": 1,
            "release_measurements": [release(measurement, host_data)],
        }));
        let mut forged: serde_json::Value =
            serde_json::from_slice(&signed_document(serde_json::json!({
                "version": 2,
                "release_measurements": [release([0x25; 48], host_data)],
            })))
            .unwrap();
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
    async fn the_version_11_fallback_admits_current_and_previous_host_data() {
        let measurement = [0x31; 48];
        let current_host_data = [0x41; 32];
        let previous_host_data = [0x51; 32];
        let document = signed_document(serde_json::json!({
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

        cache
            .ensure_member(&measurement, &current_host_data)
            .await
            .unwrap();
        cache
            .ensure_member(&measurement, &previous_host_data)
            .await
            .unwrap();
        assert_eq!(fetcher.calls(), 1);
    }

    #[tokio::test]
    async fn a_valid_release_entry_admits_its_exact_measurement_and_host_data() {
        let measurement = [0x11; 48];
        let host_data = [0x22; 32];
        let document = signed_document(serde_json::json!({
            "version": 1,
            "status": "active",
            "release_measurements": [release(measurement, host_data)],
        }));
        let fetcher = QueueFetch::new(vec![Ok(document)]);
        let cache = ReferenceCache::with_fetcher(fetcher.clone(), signing_key().verifying_key());

        cache.ensure_member(&measurement, &host_data).await.unwrap();
        assert_eq!(fetcher.calls(), 1);
        cache.ensure_member(&measurement, &host_data).await.unwrap();
        assert_eq!(fetcher.calls(), 1, "an admitted member uses the cache");
    }
}
