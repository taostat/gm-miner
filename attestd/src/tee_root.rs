//! Signed provider roots distributed by the GM registry.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{value::RawValue, Map, Value};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::Instant;
use tracing::warn;

const FORMAT: &str = "gm-tee-root-v1";
const ROOT_KEY_BYTES: [u8; 32] = [
    0x83, 0x47, 0x0f, 0x81, 0x22, 0xce, 0x41, 0x20, 0x8d, 0x9a, 0x52, 0xd0, 0x1f, 0x41, 0xc8, 0x0c,
    0x3b, 0x46, 0x0d, 0x15, 0xe2, 0x7f, 0x45, 0x11, 0xb2, 0x58, 0x63, 0xfc, 0x5a, 0x81, 0x40, 0xb9,
];
const ROOT_TTL: u64 = 30 * 24 * 60 * 60;
const ISSUED_SKEW: u64 = 300;
const MAX_SIGNATURES: usize = 4;
const RESPONSE_LIMIT: usize = 384 * 1024;
const STATE_LIMIT: u64 = 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const RETRY_DELAY: Duration = Duration::from_secs(5);
const MAINNET_REGISTRY: &str = "https://registry.saygm.com";
const TESTNET_REGISTRY: &str = "https://test-registry.saygm.com";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ReleasePair {
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DocumentFloor {
    pub version: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug)]
pub(crate) struct KubeteeBlock {
    pub document_keys: Vec<[u8; 32]>,
    pub document_floor: DocumentFloor,
    pub releases: Vec<ReleasePair>,
    pub root_expires: Option<u64>,
}

// These integers have no wire-size bound of their own. Retain the original
// decimal digits for canonical encoding and exact revision ordering.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(try_from = "Box<RawValue>")]
struct PositiveInteger(Box<RawValue>);

impl TryFrom<Box<RawValue>> for PositiveInteger {
    type Error = &'static str;

    fn try_from(raw: Box<RawValue>) -> Result<Self, Self::Error> {
        let digits = raw.get();
        if digits.starts_with('0') || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("expected a positive integer");
        }
        Ok(Self(raw))
    }
}

impl PositiveInteger {
    fn order_key(&self) -> (usize, &str) {
        let digits = self.0.get();
        (digits.len(), digits)
    }
}

// Fields are in canonical order. Each raw provider block is checked separately.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    expires: u64,
    format: String,
    gm_network: String,
    issued: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    kubetee: Option<Box<RawValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    near: Option<Box<RawValue>>,
    provider: String,
    revision: PositiveInteger,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireKubetee {
    document_floor: WireFloor,
    document_keys: Vec<Value>,
    releases: Vec<Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireFloor {
    sha256: Value,
    version: PositiveInteger,
}

#[derive(Clone, Debug)]
struct VerifiedRoot {
    head: HeadMark,
    expires: u64,
    kubetee: Option<Arc<KubeteeBlock>>,
}

impl VerifiedRoot {
    fn current_at(&self, now: u64) -> bool {
        self.head.issued <= now.saturating_add(ISSUED_SKEW) && now < self.expires
    }

    fn kubetee_block(&self) -> Result<Arc<KubeteeBlock>> {
        self.kubetee.clone().context("root is not for KubeTEE")
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PersistedHead {
    revision: PositiveInteger,
    issued: u64,
    block_hex: String,
}

#[derive(Clone, Debug)]
struct HeadMark {
    revision: PositiveInteger,
    issued: u64,
    block: Vec<u8>,
}

impl HeadMark {
    fn position(&self) -> ((usize, &str), u64) {
        (self.revision.order_key(), self.issued)
    }
}

struct HighWater {
    path: Option<PathBuf>,
    state: RwLock<Option<HeadMark>>,
}

#[derive(Clone, Debug)]
struct Cache {
    current: Option<Arc<VerifiedRoot>>,
    next_refresh: Option<Instant>,
    retry_at: Option<Instant>,
}

#[async_trait]
pub(crate) trait RootFetch: Send + Sync {
    async fn fetch(&self) -> Result<Vec<u8>>;
}

struct HttpsRootFetch {
    client: reqwest::Client,
    url: reqwest::Url,
    provider: String,
}

impl HttpsRootFetch {
    fn new(url: reqwest::Url, provider: &str) -> Result<Self> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .build()
            .context("build TEE root client")?;
        Ok(Self {
            client,
            url,
            provider: provider.to_owned(),
        })
    }
}

#[async_trait]
impl RootFetch for HttpsRootFetch {
    async fn fetch(&self) -> Result<Vec<u8>> {
        let response = self
            .client
            .get(self.url.clone())
            .query(&[("provider", self.provider.as_str())])
            .send()
            .await
            .context("fetch signed TEE root")?
            .error_for_status()
            .context("read signed TEE root response")?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "unexpected TEE root status {}",
            response.status()
        );
        crate::upstream_proxy::read_bounded(response, RESPONSE_LIMIT, "TEE root response", None)
            .await
    }
}

pub(crate) struct Reader {
    provider: String,
    network: String,
    fetcher: Arc<dyn RootFetch>,
    verifying_keys: Vec<VerifyingKey>,
    high_water: HighWater,
    cache: RwLock<Cache>,
    refresh: AsyncMutex<()>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl Reader {
    pub(crate) fn production(provider: &str, state_dir: &Path) -> Result<Arc<Self>> {
        let network = measured_network()?;
        let origin = registry_origin(&network)?;
        let url = origin.join("/attestations/tee/root")?;
        let key =
            VerifyingKey::from_bytes(&ROOT_KEY_BYTES).context("parse compiled TEE root key")?;
        let path = state_dir.join(format!("tee-root-{provider}-revision"));
        let reader = Arc::new(Self::with_parts(
            provider,
            &network,
            Arc::new(HttpsRootFetch::new(url, provider)?),
            vec![key],
            Some(path),
            Arc::new(current_unix_time),
        )?);
        reader.spawn_refresh();
        Ok(reader)
    }

    pub(crate) fn with_parts(
        provider: &str,
        network: &str,
        fetcher: Arc<dyn RootFetch>,
        verifying_keys: Vec<VerifyingKey>,
        state_path: Option<PathBuf>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Self> {
        ensure!(
            matches!(provider, "near" | "kubetee"),
            "unsupported TEE root provider"
        );
        ensure!(
            matches!(network, "mainnet" | "testnet"),
            "unsupported TEE root network"
        );
        ensure!(!verifying_keys.is_empty(), "no compiled TEE root keys");
        let high_water = HighWater::new(state_path)?;
        Ok(Self {
            provider: provider.to_owned(),
            network: network.to_owned(),
            fetcher,
            verifying_keys,
            high_water,
            cache: RwLock::new(Cache {
                current: None,
                next_refresh: None,
                retry_at: None,
            }),
            refresh: AsyncMutex::new(()),
            clock,
        })
    }

    pub(crate) async fn kubetee_block(&self) -> Result<Option<Arc<KubeteeBlock>>> {
        if let Err(error) = self.refresh_if_due().await {
            warn!(provider = %self.provider, error = %format!("{error:#}"), "TEE root refresh failed");
        }
        self.kubetee_block_at((self.clock)())
    }

    pub(crate) fn kubetee_block_at(&self, now: u64) -> Result<Option<Arc<KubeteeBlock>>> {
        let current = self
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .current
            .clone();
        match current.filter(|root| root.current_at(now)) {
            Some(root) => {
                ensure!(
                    self.high_water.matches(&root)?,
                    "no current verified KubeTEE root is available"
                );
                root.kubetee_block().map(Some)
            }
            None if !self.high_water.has_mark()? => Ok(None),
            None => bail!("no current verified KubeTEE root is available"),
        }
    }

    async fn refresh_if_due(&self) -> Result<()> {
        let _refresh = self.refresh.lock().await;
        let now_instant = Instant::now();
        let current_valid = self
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .current
            .as_ref()
            .is_some_and(|root| root.current_at((self.clock)()));
        {
            let cache = self.cache.read().unwrap_or_else(PoisonError::into_inner);
            if cache.retry_at.is_some_and(|at| now_instant < at) {
                return Ok(());
            }
            if current_valid && cache.next_refresh.is_some_and(|at| now_instant < at) {
                return Ok(());
            }
        }
        self.refresh_once().await
    }

    async fn refresh_once(&self) -> Result<()> {
        let result = async {
            let bytes = self.fetcher.fetch().await?;
            let now = (self.clock)();
            let candidate = verify_envelope(
                &bytes,
                &self.provider,
                &self.network,
                now,
                &self.verifying_keys,
            )?;
            self.high_water.accept(&candidate)?;
            Ok::<_, anyhow::Error>(candidate)
        }
        .await;
        match result {
            Ok(candidate) => {
                let mut cache = self.cache.write().unwrap_or_else(PoisonError::into_inner);
                cache.current = Some(Arc::new(candidate));
                cache.next_refresh = Some(Instant::now() + REFRESH_INTERVAL);
                cache.retry_at = None;
                Ok(())
            }
            Err(error) => {
                let saved = self.high_water.sync_saved();
                let mut cache = self.cache.write().unwrap_or_else(PoisonError::into_inner);
                cache.retry_at = Some(Instant::now() + RETRY_DELAY);
                saved?;
                Err(error)
            }
        }
    }

    fn spawn_refresh(self: &Arc<Self>) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak = Arc::downgrade(self);
        runtime.spawn(async move {
            while let Some(reader) = weak.upgrade() {
                if let Err(error) = reader.refresh_if_due().await {
                    warn!(provider = %reader.provider, error = %format!("{error:#}"), "TEE root refresh failed");
                }
                drop(reader);
                tokio::time::sleep(REFRESH_INTERVAL).await;
            }
        });
    }
}

impl HighWater {
    fn new(path: Option<PathBuf>) -> Result<Self> {
        let known = path.as_deref().map(read_head).transpose()?.flatten();
        Ok(Self {
            path,
            state: RwLock::new(known),
        })
    }

    #[cfg(test)]
    fn revision(&self) -> Option<String> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|head| head.revision.0.get().to_owned())
    }

    fn has_mark(&self) -> Result<bool> {
        Ok(self
            .state
            .try_read()
            .map_err(|_| anyhow::anyhow!("TEE root state is unavailable"))?
            .is_some())
    }

    fn matches(&self, root: &VerifiedRoot) -> Result<bool> {
        Ok(self
            .state
            .try_read()
            .map_err(|_| anyhow::anyhow!("TEE root state is unavailable"))?
            .as_ref()
            .is_some_and(|mark| {
                mark.position() == root.head.position() && mark.block == root.head.block
            }))
    }

    fn sync_saved(&self) -> Result<()> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let saved = read_head(path)?;
        let pending = {
            let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
            if let Some(saved) = saved {
                if state
                    .as_ref()
                    .is_none_or(|current| saved.position() >= current.position())
                {
                    if let Some(current) = state.as_ref() {
                        compare_head(current, &saved)?;
                    }
                    *state = Some(saved);
                    return Ok(());
                }
            }
            state.clone()
        };
        if let Some(mark) = pending {
            self.record(mark)?;
        }
        Ok(())
    }

    fn accept(&self, root: &VerifiedRoot) -> Result<()> {
        self.record(root.head.clone())
    }

    fn record(&self, candidate: HeadMark) -> Result<()> {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(known) = state.as_ref() {
            compare_head(known, &candidate)?;
        }
        let Some(path) = self.path.as_deref() else {
            *state = Some(candidate);
            return Ok(());
        };
        let mut saved_conflict = None;
        let result = with_file_lock(path, || {
            if let Some(stored) = read_head(path)? {
                if let Err(error) = compare_head(&stored, &candidate) {
                    saved_conflict = Some(stored);
                    return Err(error);
                }
                if stored.position() == candidate.position() {
                    return Ok(());
                }
            }
            write_head(path, &candidate)
        });
        let observed = saved_conflict.unwrap_or(candidate);
        if state
            .as_ref()
            .is_none_or(|known| known.position() < observed.position())
        {
            if let Some(known) = state.as_ref() {
                compare_head(known, &observed)?;
            }
            *state = Some(observed);
        }
        result
    }
}

fn compare_head(known: &HeadMark, candidate: &HeadMark) -> Result<()> {
    // Reading the same signed payload again restores the existing head.
    if known.position() == candidate.position() && known.block == candidate.block {
        return Ok(());
    }
    ensure!(
        candidate.revision.order_key() >= known.revision.order_key(),
        "TEE root revision rollback"
    );
    if candidate.revision.order_key() == known.revision.order_key() {
        ensure!(
            candidate.block == known.block,
            "TEE root block changed at the same revision"
        );
        ensure!(
            candidate.issued > known.issued,
            "TEE root issuance moved backwards at the same revision"
        );
    }
    Ok(())
}

fn read_head(path: &Path) -> Result<Option<HeadMark>> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("read TEE root state {}", path.display()))
        }
    };
    let mut bytes = Vec::new();
    file.take(STATE_LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= STATE_LIMIT,
        "TEE root state is oversized"
    );
    let record: PersistedHead = serde_json::from_slice(&bytes)?;
    let block = hex::decode(&record.block_hex).context("decode TEE root state block")?;
    if parse_canonical(&block, "persisted TEE root block").is_err() {
        parse_kubetee_block(&block)?;
    }
    Ok(Some(HeadMark {
        revision: record.revision,
        issued: record.issued,
        block,
    }))
}

fn with_file_lock<T>(path: &Path, action: impl FnOnce() -> Result<T>) -> Result<T> {
    let lock_path = path.with_extension("lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    let mut lock = fd_lock::RwLock::new(file);
    let _guard = lock.write()?;
    action()
}

fn write_head(path: &Path, head: &HeadMark) -> Result<()> {
    static NEXT_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let record = PersistedHead {
        revision: head.revision.clone(),
        issued: head.issued,
        block_hex: hex::encode(&head.block),
    };
    let bytes = serde_json::to_vec(&record)?;
    let temp = path.with_extension(format!(
        "tmp-{}",
        NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&temp, bytes)
        .with_context(|| format!("write TEE root state {}", temp.display()))?;
    std::fs::rename(&temp, path)
        .with_context(|| format!("replace TEE root state {}", path.display()))?;
    std::fs::File::open(path.parent().context("TEE root state has no directory")?)?.sync_all()?;
    Ok(())
}

pub(crate) fn measured_network() -> Result<String> {
    match std::env::var("GM_NETWORK") {
        Ok(network) if network == "mainnet" || network == "testnet" => Ok(network),
        Ok(_) => bail!("GM_NETWORK must be mainnet or testnet"),
        Err(std::env::VarError::NotPresent) => Ok("mainnet".to_owned()),
        Err(std::env::VarError::NotUnicode(_)) => bail!("GM_NETWORK is not valid Unicode"),
    }
}

pub(crate) fn registry_origin(network: &str) -> Result<reqwest::Url> {
    let origin = match network {
        "mainnet" => MAINNET_REGISTRY,
        "testnet" => TESTNET_REGISTRY,
        _ => bail!("unsupported TEE root network"),
    };
    reqwest::Url::parse(origin).context("parse compiled registry origin")
}

fn current_unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn verify_envelope(
    bytes: &[u8],
    expected_provider: &str,
    expected_network: &str,
    now: u64,
    verifying_keys: &[VerifyingKey],
) -> Result<VerifiedRoot> {
    let envelope = parse_canonical(bytes, "TEE root envelope")?;
    exact_fields(&envelope, &["payload", "signatures"], "envelope")?;
    let payload_text = envelope["payload"]
        .as_str()
        .context("TEE root envelope payload is not a string")?;
    let payload_bytes = payload_text.as_bytes();
    let signatures = parse_signatures(&envelope["signatures"])?;
    verify_signature_list(payload_bytes, &signatures, verifying_keys)?;
    let payload: Payload = serde_json::from_slice(payload_bytes)?;
    ensure!(
        serde_json::to_vec(&payload)? == payload_bytes,
        "TEE root payload is not canonical JSON"
    );
    ensure!(payload.format == FORMAT, "unsupported TEE root format");
    ensure!(
        payload.provider == expected_provider,
        "TEE root names another provider"
    );
    ensure!(
        payload.gm_network == expected_network,
        "TEE root is for another network"
    );
    ensure!(
        matches!(expected_network, "mainnet" | "testnet"),
        "unsupported TEE root network"
    );
    let Payload {
        issued,
        expires,
        revision,
        ..
    } = payload;
    ensure!(
        issued.checked_add(ROOT_TTL) == Some(expires),
        "TEE root expiry must equal issued plus 30 days"
    );
    ensure!(
        issued <= now.saturating_add(ISSUED_SKEW),
        "TEE root issue time is too far in the future"
    );
    ensure!(expires > now, "TEE root has expired");
    let (raw, kubetee) = match (expected_provider, payload.kubetee, payload.near) {
        ("kubetee", Some(raw), None) => {
            let mut block = parse_kubetee_block(raw.get().as_bytes())?;
            block.root_expires = Some(expires);
            (raw, Some(Arc::new(block)))
        }
        ("near", None, Some(raw)) => {
            validate_near_block(&parse_canonical(raw.get().as_bytes(), "root.near")?)?;
            (raw, None)
        }
        _ => bail!("expected exactly the named TEE root provider block"),
    };
    Ok(VerifiedRoot {
        head: HeadMark {
            revision,
            issued,
            block: raw.get().as_bytes().to_vec(),
        },
        expires,
        kubetee,
    })
}

fn parse_signatures(value: &Value) -> Result<Vec<([u8; 32], [u8; 64])>> {
    let signatures = value
        .as_array()
        .context("TEE root signatures are not an array")?;
    ensure!(
        (1..=MAX_SIGNATURES).contains(&signatures.len()),
        "TEE root signatures must contain 1 to 4 entries"
    );
    let mut parsed = Vec::with_capacity(signatures.len());
    for entry in signatures {
        exact_fields(entry, &["key", "sig"], "root signature")?;
        parsed.push((
            decode_hex_field::<32>(&entry["key"], "signature.key")?,
            decode_hex_field::<64>(&entry["sig"], "signature.sig")?,
        ));
    }
    ensure!(
        parsed.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "TEE root signature keys must be sorted and unique"
    );
    Ok(parsed)
}

fn verify_signature_list(
    payload: &[u8],
    signatures: &[([u8; 32], [u8; 64])],
    verifying_keys: &[VerifyingKey],
) -> Result<()> {
    for (key_bytes, signature_bytes) in signatures {
        let Some(key) = verifying_keys
            .iter()
            .find(|key| key.as_bytes() == key_bytes)
        else {
            continue;
        };
        let signature = Signature::from_bytes(signature_bytes);
        if key.verify_strict(payload, &signature).is_ok() {
            return Ok(());
        }
    }
    bail!("TEE root has no valid signature from a compiled root key")
}

fn validate_near_block(block: &Value) -> Result<()> {
    let fields = exact_fields(
        block,
        &[
            "compose_repo",
            "gateway_app_ids",
            "model_app_ids",
            "launcher_composes",
            "os_images",
            "kms_roots",
        ],
        "root.near",
    )?;
    ensure!(
        fields["compose_repo"]
            .as_str()
            .is_some_and(|value| !value.is_empty()),
        "root.near.compose_repo must be a nonempty string"
    );
    check_hex_list(&fields["gateway_app_ids"], 20, 1, 8, "gateway_app_ids")?;
    check_hex_list(&fields["model_app_ids"], 20, 1, 8, "model_app_ids")?;
    check_hex_list(&fields["launcher_composes"], 32, 1, 8, "launcher_composes")?;
    check_hex_list(&fields["kms_roots"], 91, 1, 8, "kms_roots")?;
    validate_os_images(&fields["os_images"])?;
    Ok(())
}

fn validate_os_images(value: &Value) -> Result<()> {
    let images = value
        .as_array()
        .context("root.near.os_images is not an array")?;
    ensure!(
        (1..=8).contains(&images.len()),
        "root.near.os_images count is invalid"
    );
    let mut hashes = Vec::with_capacity(images.len());
    for image in images {
        exact_fields(
            image,
            &["os_image_hash", "mrtd", "rtmr1", "rtmr2"],
            "root.near.os_image",
        )?;
        hashes.push(decode_hex_field::<32>(
            &image["os_image_hash"],
            "os_image_hash",
        )?);
        for field in ["mrtd", "rtmr1", "rtmr2"] {
            decode_hex_field::<48>(&image[field], field)?;
        }
    }
    ensure!(
        hashes.windows(2).all(|pair| pair[0] < pair[1]),
        "root.near.os_images hashes must be sorted and unique"
    );
    Ok(())
}

fn parse_kubetee_block(bytes: &[u8]) -> Result<KubeteeBlock> {
    let mut block: WireKubetee = serde_json::from_slice(bytes)?;
    for row in &mut block.releases {
        row.sort_all_objects();
    }
    ensure!(
        serde_json::to_vec(&block)? == bytes,
        "root.kubetee is not canonical JSON"
    );
    let key_values = &block.document_keys;
    ensure!(
        (1..=4).contains(&key_values.len()),
        "root.kubetee.document_keys count is invalid"
    );
    let mut document_keys = Vec::with_capacity(key_values.len());
    for value in key_values {
        document_keys.push(decode_hex_field::<32>(value, "document key")?);
    }
    ensure!(
        document_keys.windows(2).all(|pair| pair[0] < pair[1]),
        "root.kubetee.document_keys must be sorted and unique"
    );
    let floor = block.document_floor;
    let document_floor = DocumentFloor {
        // Every supplier document version is at most 2^53 - 1. Larger
        // floors still participate in byte-for-byte root comparisons.
        version: floor.version.0.get().parse().unwrap_or(u64::MAX),
        sha256: decode_hex_field::<32>(&floor.sha256, "document_floor.sha256")?,
    };
    let releases_value = &block.releases;
    ensure!(
        releases_value.len() <= 32,
        "root.kubetee.releases has too many entries"
    );
    let mut releases = Vec::with_capacity(releases_value.len());
    for release in releases_value {
        releases.push(parse_release(release)?);
    }
    ensure!(
        releases.windows(2).all(|pair| pair[0] < pair[1]),
        "root.kubetee.releases must be sorted and unique"
    );
    Ok(KubeteeBlock {
        document_keys,
        document_floor,
        releases,
        root_expires: None,
    })
}

fn parse_release(value: &Value) -> Result<ReleasePair> {
    let fields = exact_fields(
        value,
        &[
            "measurement",
            "host_data",
            "image_ref",
            "initdata_sha384",
            "published_at",
        ],
        "root.kubetee.release",
    )?;
    let measurement = decode_hex_field::<48>(&fields["measurement"], "measurement")?;
    let host_data = decode_hex_field::<32>(&fields["host_data"], "host_data")?;
    let initdata = text(&fields["initdata_sha384"], "initdata_sha384")?;
    ensure!(
        is_lower_hex(initdata, 96),
        "root.kubetee.release.initdata_sha384 must be 96 lowercase hex characters"
    );
    ensure!(
        initdata.starts_with(&hex::encode(host_data)),
        "initdata_sha384 must start with host_data"
    );
    let image_ref = text(&fields["image_ref"], "image_ref")?;
    let (name, digest) = image_ref
        .rsplit_once("@sha256:")
        .context("image_ref is not digest-pinned")?;
    ensure!(
        !name.is_empty()
            && !name.contains('@')
            && !name
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
            && is_lower_hex(digest, 64),
        "image_ref must be digest-pinned with @sha256 and lowercase hex"
    );
    validate_published_at(text(&fields["published_at"], "published_at")?)?;
    Ok(ReleasePair {
        measurement,
        host_data,
    })
}

fn validate_published_at(value: &str) -> Result<()> {
    ensure!(
        value.len() == 20
            && value.as_bytes().get(4) == Some(&b'-')
            && value.as_bytes().get(7) == Some(&b'-')
            && value.as_bytes().get(10) == Some(&b'T')
            && value.as_bytes().get(13) == Some(&b':')
            && value.as_bytes().get(16) == Some(&b':')
            && value.ends_with('Z'),
        "published_at must be YYYY-MM-DDTHH:MM:SSZ"
    );
    ensure!(
        !value.starts_with("0000")
            && !value.ends_with(":60Z")
            && value.bytes().filter(u8::is_ascii_digit).count() == 14,
        "published_at is not a valid UTC timestamp"
    );
    chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%SZ")
        .context("published_at is not a valid UTC timestamp")?;
    Ok(())
}

fn check_hex_list(value: &Value, bytes: usize, min: usize, max: usize, name: &str) -> Result<()> {
    let values = value
        .as_array()
        .with_context(|| format!("root.near.{name} is not an array"))?;
    ensure!(
        (min..=max).contains(&values.len()),
        "root.near.{name} count is invalid"
    );
    let mut previous: Option<Vec<u8>> = None;
    for value in values {
        let text = text(value, name)?;
        ensure!(
            is_lower_hex(text, bytes * 2),
            "root.near.{name} has invalid lowercase hex"
        );
        let current = hex::decode(text)?;
        ensure!(
            previous.as_ref().is_none_or(|old| old < &current),
            "root.near.{name} must be sorted and unique"
        );
        previous = Some(current);
    }
    Ok(())
}

pub(crate) fn exact_fields<'a>(
    value: &'a Value,
    names: &[&str],
    label: &str,
) -> Result<&'a Map<String, Value>> {
    let object = value
        .as_object()
        .with_context(|| format!("{label} is not an object"))?;
    ensure!(
        object.len() == names.len() && names.iter().all(|name| object.contains_key(*name)),
        "{label} does not have exactly the required fields"
    );
    Ok(object)
}

fn text<'a>(value: &'a Value, label: &str) -> Result<&'a str> {
    value
        .as_str()
        .with_context(|| format!("{label} must be a string"))
}

fn decode_hex_field<const N: usize>(value: &Value, label: &str) -> Result<[u8; N]> {
    let value = text(value, label)?;
    ensure!(
        is_lower_hex(value, N * 2),
        "{label} must be {} lowercase hexadecimal characters",
        N * 2
    );
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes).with_context(|| format!("decode {label}"))?;
    Ok(bytes)
}

pub(crate) fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn canonical(value: &Value) -> Result<Vec<u8>> {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    serde_json::to_vec(&sorted).context("canonicalize TEE root JSON")
}

fn parse_canonical(bytes: &[u8], label: &str) -> Result<Value> {
    let value =
        crate::strict_json::parse_unique_json(bytes).with_context(|| format!("parse {label}"))?;
    ensure!(canonical(&value)? == bytes, "{label} is not canonical JSON");
    Ok(value)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test fixtures fail on malformed data")]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Mutex;

    const NOW: u64 = 1_800_000_000;

    fn temporary_state_dir() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "gm-tee-root-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn source() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/kubetee/root-v1.json")).unwrap()
    }

    fn signed_root(
        key: &SigningKey,
        revision: u64,
        issued: u64,
        mutate: impl FnOnce(&mut Value),
    ) -> (Vec<u8>, VerifyingKey) {
        let mut provider_block = source()["kubetee"].clone();
        mutate(&mut provider_block);
        let payload = json!({
            "format": FORMAT,
            "provider": "kubetee",
            "gm_network": "testnet",
            "revision": revision,
            "issued": issued,
            "expires": issued + ROOT_TTL,
            "kubetee": provider_block,
        });
        let payload_bytes = canonical(&payload).unwrap();
        sign_payload(key, payload_bytes)
    }

    fn sign_payload(key: &SigningKey, payload_bytes: Vec<u8>) -> (Vec<u8>, VerifyingKey) {
        let signature = key.sign(&payload_bytes);
        let envelope = json!({
            "payload": String::from_utf8(payload_bytes).unwrap(),
            "signatures": [{
                "key": hex::encode(key.verifying_key().as_bytes()),
                "sig": hex::encode(signature.to_bytes()),
            }],
        });
        (canonical(&envelope).unwrap(), key.verifying_key())
    }

    fn verified(revision: u64, issued: u64, byte: u8) -> VerifiedRoot {
        let block = json!({"value": byte});
        VerifiedRoot {
            head: HeadMark {
                revision: PositiveInteger(serde_json::value::to_raw_value(&revision).unwrap()),
                issued,
                block: canonical(&block).unwrap(),
            },
            expires: issued + ROOT_TTL,
            kubetee: None,
        }
    }

    #[test]
    fn large_root_integers_keep_their_exact_order_and_floor_across_restarts() {
        let key = SigningKey::from_bytes(&[0x19; 32]);
        let (bytes, public) = signed_root(&key, 1, NOW, |_| {});
        let envelope: Value = serde_json::from_slice(&bytes).unwrap();
        let payload = envelope["payload"].as_str().unwrap();
        let wide = |revision: &str, floor: &str| {
            let text = payload
                .replace("\"revision\":1", &format!("\"revision\":{revision}"))
                .replace("\"version\":166", &format!("\"version\":{floor}"));
            let (bytes, _) = sign_payload(&key, text.into_bytes());
            verify_envelope(&bytes, "kubetee", "testnet", NOW, &[public])
        };
        let large = "18446744073709551616";
        let larger = "18446744073709551617";
        let dir = temporary_state_dir();
        let path = dir.join("head");
        let mark = HighWater::new(Some(path.clone())).unwrap();
        mark.accept(&wide("1", large).unwrap()).unwrap();
        assert!(mark.accept(&wide("1", larger).unwrap()).is_err());
        mark.accept(&wide(larger, large).unwrap()).unwrap();
        let restarted = HighWater::new(Some(path)).unwrap();
        assert!(restarted.accept(&wide(large, large).unwrap()).is_err());
        assert!(wide("1.0", "166").is_err());
        assert!(wide("1", "1e2").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn canonical_near_payload_matches_the_wire_digest_and_requires_its_own_block() {
        use sha2::{Digest as _, Sha256};
        let key = SigningKey::from_bytes(&[0x19; 32]);
        let mut payload = json!({
            "format": FORMAT, "provider": "near", "gm_network": "mainnet",
            "revision": 1, "issued": NOW, "expires": NOW + ROOT_TTL,
            "near": {
                "compose_repo": "example/compose",
                "gateway_app_ids": ["11".repeat(20)],
                "model_app_ids": ["22".repeat(20)],
                "launcher_composes": ["33".repeat(32)],
                "os_images": [{
                    "os_image_hash": "44".repeat(32), "mrtd": "55".repeat(48),
                    "rtmr1": "66".repeat(48), "rtmr2": "77".repeat(48),
                }],
                "kms_roots": ["88".repeat(91)]
            }
        });
        let bytes = canonical(&payload).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "fe5c7e3b60b5364ae9efc64b10a964ce09c55b0171273f0bc974f39b1693b0b0"
        );
        let (bytes, public) = sign_payload(&key, bytes);
        let root = verify_envelope(&bytes, "near", "mainnet", NOW, &[public]).unwrap();
        assert!(root.kubetee_block().is_err());
        payload["kubetee"] = source()["kubetee"].take();
        let (both, _) = sign_payload(&key, canonical(&payload).unwrap());
        assert!(verify_envelope(&both, "near", "mainnet", NOW, &[public]).is_err());
    }

    #[test]
    fn canonical_root_fixture_verifies_and_yields_typed_kubetee_values() {
        let key = SigningKey::from_bytes(&[0x19; 32]);
        let (bytes, verifying_key) = signed_root(&key, 1, NOW, |_| {});
        let root = verify_envelope(&bytes, "kubetee", "testnet", NOW, &[verifying_key]).unwrap();
        let block = root.kubetee_block().unwrap();
        assert_eq!(block.document_keys.len(), 1);
        assert_eq!(block.document_floor.version, 166);
        assert_eq!(block.releases.len(), 3);
    }

    #[tokio::test]
    async fn a_partial_response_is_not_a_root_refresh() {
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(|| async { (reqwest::StatusCode::PARTIAL_CONTENT, "body") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        assert!(HttpsRootFetch::new(url, "kubetee")
            .unwrap()
            .fetch()
            .await
            .is_err());
    }

    #[test]
    fn canonical_root_sorts_nested_fields_and_matches_the_fixture_digest() {
        use sha2::{Digest as _, Sha256};
        let (bytes, _) = signed_root(&SigningKey::from_bytes(&[0x19; 32]), 1, NOW, |_| {});
        let envelope: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "874cd6dcbfdf7076e928d78ac91015db249e8b8d37049a1e66329928079ad54d"
        );
        assert_eq!(
            hex::encode(Sha256::digest(envelope["payload"].as_str().unwrap())),
            "773229480b2cc5559f5454b435406af1784a9b1f0c5aa0d88c248ea463353913"
        );
        assert!(parse_canonical(br#"{"a":[{"z":0,"b":1}]}"#, "root").is_err());
    }

    #[tokio::test]
    async fn cached_root_reads_do_not_wait_for_persistence() {
        let dir = temporary_state_dir();
        let path = dir.join("head");
        let key = SigningKey::from_bytes(&[0x27; 32]);
        let (bytes, public) = signed_root(&key, 1, NOW, |_| {});
        let reader = Reader::with_parts(
            "kubetee",
            "testnet",
            Arc::new(QueueFetch::new(vec![Ok(bytes)])),
            vec![public],
            Some(path),
            Arc::new(|| NOW),
        )
        .unwrap();
        reader.refresh_once().await.unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let guard = reader.high_water.state.write().unwrap();
            scope.spawn(|| {
                let _ = tx.send(reader.kubetee_block_at(NOW).is_err());
            });
            let refused = rx.recv_timeout(Duration::from_secs(2));
            drop(guard);
            assert!(refused.unwrap());
        });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn root_refresh_publishes_before_the_caller_can_cancel() {
        let dir = temporary_state_dir();
        let path = dir.join("head");
        let key = SigningKey::from_bytes(&[0x27; 32]);
        let (bytes, public) = signed_root(&key, 1, NOW, |_| {});
        let reader = Reader::with_parts(
            "kubetee",
            "testnet",
            Arc::new(QueueFetch::new(vec![Ok(bytes)])),
            vec![public],
            Some(path),
            Arc::new(|| NOW),
        )
        .unwrap();

        let refresh = reader.kubetee_block();
        tokio::pin!(refresh);
        assert!(matches!(
            futures_util::poll!(&mut refresh),
            std::task::Poll::Ready(Ok(Some(_)))
        ));
        assert!(reader.kubetee_block_at(NOW).unwrap().is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn release_dates_and_image_names_follow_the_wire_format() {
        for date in [
            "0000-01-01T00:00:00Z",
            "2026-01-01T00:00:60Z",
            "2026- 1-01T00:00:00Z",
        ] {
            assert!(validate_published_at(date).is_err(), "{date}");
        }
        let mut release = source()["kubetee"]["releases"][0].take();
        release["image_ref"] = format!("a\u{1c}b@sha256:{}", "a".repeat(64)).into();
        assert!(parse_release(&release).is_err());
    }

    #[tokio::test]
    async fn a_verified_root_cannot_return_to_compiled_values_on_a_state_write_error() {
        let dir = temporary_state_dir();
        let path = dir.join("head");
        let key = SigningKey::from_bytes(&[0x27; 32]);
        let (bytes, public) = signed_root(&key, 2, NOW, |_| {});
        let reader = Reader::with_parts(
            "kubetee",
            "testnet",
            Arc::new(QueueFetch::new(vec![
                Ok(bytes),
                Err(anyhow::anyhow!("offline")),
            ])),
            vec![public],
            Some(path.clone()),
            Arc::new(|| NOW),
        )
        .unwrap();
        std::fs::create_dir(path.with_extension("lock")).unwrap();
        assert!(reader.refresh_once().await.is_err());
        assert!(reader.kubetee_block_at(NOW).is_err());
        std::fs::remove_dir(path.with_extension("lock")).unwrap();
        assert!(reader.refresh_once().await.is_err());
        let restarted = HighWater::new(Some(path)).unwrap();
        assert_eq!(restarted.revision().as_deref(), Some("2"));
        assert!(restarted.accept(&verified(1, NOW, 1)).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_reader_observing_a_newer_persisted_revision_stops_using_its_cache() {
        let dir = temporary_state_dir();
        let path = dir.join("head");
        let key = SigningKey::from_bytes(&[0x27; 32]);
        let (bytes, public) = signed_root(&key, 1, NOW, |_| {});
        let reader = Reader::with_parts(
            "kubetee",
            "testnet",
            Arc::new(QueueFetch::new(vec![
                Ok(bytes.clone()),
                Err(anyhow::anyhow!("offline")),
                Ok(bytes),
            ])),
            vec![public],
            Some(path.clone()),
            Arc::new(|| NOW),
        )
        .unwrap();
        reader.refresh_once().await.unwrap();
        HighWater::new(Some(path))
            .unwrap()
            .accept(&verified(2, NOW, 3))
            .unwrap();
        assert!(reader.refresh_once().await.is_err());
        assert!(reader.kubetee_block_at(NOW).is_err());
        assert!(reader.refresh_once().await.is_err());
        assert!(reader.kubetee_block_at(NOW).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn polling_ends_when_the_last_reader_is_dropped() {
        let key = SigningKey::from_bytes(&[0x27; 32]);
        let (bytes, public) = signed_root(&key, 1, NOW, |_| {});
        let fetch = Arc::new(QueueFetch::new(vec![Ok(bytes.clone()), Ok(bytes)]));
        let reader = Arc::new(
            Reader::with_parts(
                "kubetee",
                "testnet",
                fetch.clone(),
                vec![public],
                None,
                Arc::new(|| NOW),
            )
            .unwrap(),
        );
        reader.spawn_refresh();
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(fetch.calls(), 1);
        drop(reader);
        tokio::time::advance(REFRESH_INTERVAL).await;
        tokio::task::yield_now().await;
        assert_eq!(fetch.calls(), 1);
    }

    #[test]
    fn registry_origins_are_compiled_for_each_network() {
        assert_eq!(
            registry_origin("mainnet").unwrap().as_str(),
            "https://registry.saygm.com/"
        );
        assert_eq!(
            registry_origin("testnet").unwrap().as_str(),
            "https://test-registry.saygm.com/"
        );
        assert!(registry_origin("other").is_err());
    }

    #[test]
    fn any_matching_compiled_signature_can_verify_the_envelope() {
        let first = SigningKey::from_bytes(&[0x21; 32]);
        let second = SigningKey::from_bytes(&[0x32; 32]);
        let (valid, _) = signed_root(&second, 1, NOW, |_| {});
        let mut envelope: Value = serde_json::from_slice(&valid).unwrap();
        let payload = envelope["payload"].as_str().unwrap().as_bytes();
        let mut invalid_signature = first.sign(payload).to_bytes();
        invalid_signature[0] ^= 1;
        let mut signatures = vec![
            json!({
                "key": hex::encode(first.verifying_key().as_bytes()),
                "sig": hex::encode(invalid_signature),
            }),
            json!({
                "key": hex::encode(second.verifying_key().as_bytes()),
                "sig": hex::encode(second.sign(payload).to_bytes()),
            }),
        ];
        signatures.sort_by(|left, right| left["key"].as_str().cmp(&right["key"].as_str()));
        envelope["signatures"] = signatures.into();
        let bytes = canonical(&envelope).unwrap();
        assert!(verify_envelope(
            &bytes,
            "kubetee",
            "testnet",
            NOW,
            &[first.verifying_key(), second.verifying_key()]
        )
        .is_ok());
        assert!(
            verify_envelope(&bytes, "kubetee", "testnet", NOW, &[first.verifying_key()]).is_err()
        );
    }

    #[test]
    fn root_envelope_refuses_bad_signature_wrong_network_expiry_and_future_issue() {
        let key = SigningKey::from_bytes(&[0x27; 32]);
        let (valid, verifying_key) = signed_root(&key, 1, NOW, |_| {});
        let mut forged = serde_json::from_slice::<Value>(&valid).unwrap();
        forged["payload"] = forged["payload"]
            .as_str()
            .unwrap()
            .replace("\"revision\":1", "\"revision\":2")
            .into();
        let forged = canonical(&forged).unwrap();
        assert!(verify_envelope(&forged, "kubetee", "testnet", NOW, &[verifying_key]).is_err());
        assert!(verify_envelope(&valid, "kubetee", "mainnet", NOW, &[verifying_key]).is_err());
        assert!(verify_envelope(
            &valid,
            "kubetee",
            "testnet",
            NOW + ROOT_TTL,
            &[verifying_key]
        )
        .is_err());
        let (future, future_key) = signed_root(&key, 1, NOW + ISSUED_SKEW + 1, |_| {});
        assert!(verify_envelope(&future, "kubetee", "testnet", NOW, &[future_key]).is_err());
        let (boundary, boundary_key) = signed_root(&key, 1, NOW + ISSUED_SKEW, |_| {});
        assert!(verify_envelope(&boundary, "kubetee", "testnet", NOW, &[boundary_key]).is_ok());
    }

    #[test]
    fn strict_root_payload_and_provider_block_rules_match_the_public_vector() {
        let key = SigningKey::from_bytes(&[0x31; 32]);
        let (valid, verifying_key) = signed_root(&key, 1, NOW, |_| {});
        for mutation in [
            |value: &mut Value| value["releases"][0]["host_data"] = "A".repeat(64).into(),
            |value: &mut Value| value["document_keys"] = json!([]),
            |value: &mut Value| value["releases"][0]["initdata_sha384"] = "f".repeat(96).into(),
            |value: &mut Value| value["releases"][0]["image_ref"] = "latest".into(),
        ] {
            let (invalid, key) = signed_root(&key, 1, NOW, mutation);
            assert!(verify_envelope(&invalid, "kubetee", "testnet", NOW, &[key]).is_err());
        }
        let mut extra = serde_json::from_slice::<Value>(&valid).unwrap();
        let mut payload: Value = serde_json::from_str(extra["payload"].as_str().unwrap()).unwrap();
        payload["kubetee"]["unexpected"] = true.into();
        extra["payload"] = String::from_utf8(canonical(&payload).unwrap())
            .unwrap()
            .into();
        let payload_bytes = extra["payload"].as_str().unwrap().as_bytes();
        let sig = key.sign(payload_bytes);
        extra["signatures"][0]["sig"] = hex::encode(sig.to_bytes()).into();
        assert!(verify_envelope(
            &canonical(&extra).unwrap(),
            "kubetee",
            "testnet",
            NOW,
            &[verifying_key]
        )
        .is_err());
        assert!(parse_canonical(br#"{"format":"gm-tee-root-v1","format":"x"}"#, "root").is_err());
        assert!(parse_canonical(br#"{"format": "gm-tee-root-v1"}"#, "root").is_err());
    }

    #[test]
    fn root_updates_wait_for_the_configured_state_directory() {
        let dir = temporary_state_dir();
        let missing = dir.join("absent");
        let mark = HighWater::new(Some(missing.join("head"))).unwrap();
        let result = mark.accept(&verified(2, NOW, 1));
        let created = missing.exists();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(result.is_err());
        assert!(!created);
        assert_eq!(mark.revision().as_deref(), Some("2"));
    }

    #[test]
    fn a_peer_cannot_change_the_block_of_a_pending_revision() {
        let directory = temporary_state_dir();
        let path = directory.join("head");
        let reader = HighWater::new(Some(path.clone())).unwrap();
        let original = verified(2, NOW, 1);
        let other = verified(2, NOW + 1, 2);
        let lock = path.with_extension("lock");
        std::fs::create_dir(&lock).unwrap();
        assert!(reader.accept(&original).is_err());
        std::fs::remove_dir(lock).unwrap();
        HighWater::new(Some(path)).unwrap().accept(&other).unwrap();
        assert!(reader.sync_saved().is_err());
        assert!(reader.accept(&original).is_err());
        assert!(reader.matches(&original).unwrap());
        assert!(reader.accept(&other).is_err());
        reader.accept(&verified(3, NOW, 2)).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_rejected_block_does_not_replace_a_peer_saved_revision() {
        let directory = temporary_state_dir();
        let path = directory.join("head");
        let reader = HighWater::new(Some(path.clone())).unwrap();
        let peer = HighWater::new(Some(path)).unwrap();
        let saved = verified(2, NOW, 1);
        peer.accept(&saved).unwrap();
        assert!(reader.accept(&verified(2, NOW + 1, 2)).is_err());
        assert!(reader.matches(&saved).unwrap());
        reader.accept(&saved).unwrap();
        reader.accept(&verified(2, NOW + 2, 1)).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn a_cached_root_observes_the_issue_time_tolerance() {
        let key = SigningKey::from_bytes(&[0x45; 32]);
        let (bytes, public) = signed_root(&key, 1, NOW, |_| {});
        let reader = Reader::with_parts(
            "kubetee",
            "testnet",
            Arc::new(QueueFetch::new(vec![Ok(bytes)])),
            vec![public],
            None,
            Arc::new(|| NOW),
        )
        .unwrap();
        reader.refresh_once().await.unwrap();
        assert!(reader
            .kubetee_block_at(NOW - ISSUED_SKEW)
            .unwrap()
            .is_some());
        assert!(reader.kubetee_block_at(NOW - ISSUED_SKEW - 1).is_err());
    }

    #[test]
    fn persisted_revision_rules_allow_equal_renewal_and_refuse_rollback_or_changed_block() {
        let directory = temporary_state_dir();
        let path = directory.join("root-state");
        let high_water = HighWater::new(Some(path.clone())).unwrap();
        high_water.accept(&verified(1, NOW, 1)).unwrap();
        high_water.accept(&verified(1, NOW + 1, 1)).unwrap();
        assert!(high_water.accept(&verified(1, NOW + 2, 2)).is_err());
        assert!(high_water.accept(&verified(0, NOW + 2, 1)).is_err());
        high_water.accept(&verified(2, NOW - 100, 2)).unwrap();

        let restarted = HighWater::new(Some(path)).unwrap();
        assert_eq!(restarted.revision().as_deref(), Some("2"));
        assert!(restarted.accept(&verified(1, NOW + 3, 1)).is_err());
        assert!(restarted.accept(&verified(2, NOW - 101, 2)).is_err());
        restarted.accept(&verified(2, NOW + 1, 2)).unwrap();
        restarted.accept(&verified(2, NOW + 2, 2)).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn failed_refresh_keeps_the_verified_root_until_its_expiry() {
        let key = SigningKey::from_bytes(&[0x45; 32]);
        let (bytes, verifying_key) = signed_root(&key, 1, NOW, |_| {});
        let fetcher = Arc::new(QueueFetch::new(vec![
            Ok(bytes),
            Err(anyhow::anyhow!("offline")),
        ]));
        let current = Arc::new(AtomicU64::new(NOW));
        let clock = Arc::clone(&current);
        let reader = Reader::with_parts(
            "kubetee",
            "testnet",
            fetcher,
            vec![verifying_key],
            None,
            Arc::new(move || clock.load(Ordering::SeqCst)),
        )
        .unwrap();
        assert!(reader.kubetee_block().await.unwrap().is_some());
        assert_eq!(reader.high_water.revision().as_deref(), Some("1"));
        assert!(reader.refresh_once().await.is_err());
        current.store(NOW + ROOT_TTL - 1, Ordering::SeqCst);
        assert_eq!(
            reader
                .kubetee_block()
                .await
                .unwrap()
                .unwrap()
                .releases
                .len(),
            3
        );
        current.store(NOW + ROOT_TTL, Ordering::SeqCst);
        assert!(reader.kubetee_block_at(NOW + ROOT_TTL).is_err());
    }

    #[tokio::test]
    async fn expired_roots_remain_refused_after_restart() {
        let directory = temporary_state_dir();
        let path = directory.join("kubetee-root-revision");
        let key = SigningKey::from_bytes(&[0x57; 32]);
        let (bytes, verifying_key) = signed_root(&key, 1, NOW, |_| {});
        let reader = Reader::with_parts(
            "kubetee",
            "testnet",
            Arc::new(QueueFetch::new(vec![Ok(bytes)])),
            vec![verifying_key],
            Some(path.clone()),
            Arc::new(|| NOW),
        )
        .unwrap();
        assert!(reader.kubetee_block().await.unwrap().is_some());

        let restarted = Reader::with_parts(
            "kubetee",
            "testnet",
            Arc::new(QueueFetch::new(vec![Err(anyhow::anyhow!("offline"))])),
            vec![verifying_key],
            Some(path),
            Arc::new(|| NOW + ROOT_TTL),
        )
        .unwrap();
        assert_eq!(restarted.high_water.revision().as_deref(), Some("1"));
        assert!(restarted.kubetee_block().await.is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn refresh_uses_the_kubetee_interval_and_retries_after_backoff() {
        let key = SigningKey::from_bytes(&[0x63; 32]);
        let (bytes, verifying_key) = signed_root(&key, 1, NOW, |_| {});
        let (next_bytes, _) = signed_root(&key, 2, NOW + 1, |_| {});
        let fetcher = Arc::new(QueueFetch::new(vec![
            Ok(bytes),
            Err(anyhow::anyhow!("offline")),
            Ok(next_bytes),
        ]));
        let reader = Reader::with_parts(
            "kubetee",
            "testnet",
            fetcher.clone(),
            vec![verifying_key],
            None,
            Arc::new(|| NOW),
        )
        .unwrap();
        assert!(reader.kubetee_block().await.unwrap().is_some());
        assert_eq!(fetcher.calls(), 1);
        let next_refresh = reader
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .next_refresh
            .unwrap();
        let refresh_in = next_refresh.duration_since(Instant::now());
        assert!(refresh_in <= REFRESH_INTERVAL);
        assert!(refresh_in >= REFRESH_INTERVAL.saturating_sub(Duration::from_secs(1)));
        reader.refresh_if_due().await.unwrap();
        assert_eq!(fetcher.calls(), 1);

        reader
            .cache
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .next_refresh = Some(Instant::now() - Duration::from_secs(1));
        assert!(reader.refresh_if_due().await.is_err());
        assert_eq!(fetcher.calls(), 2);
        let retry_at = reader
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .retry_at
            .unwrap();
        let retry_in = retry_at.duration_since(Instant::now());
        assert!(retry_in <= RETRY_DELAY);
        assert!(retry_in >= RETRY_DELAY.saturating_sub(Duration::from_secs(1)));
        reader.refresh_if_due().await.unwrap();
        assert_eq!(fetcher.calls(), 2);
        reader
            .cache
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .retry_at = Some(Instant::now() - Duration::from_secs(1));
        reader.refresh_if_due().await.unwrap();
        assert_eq!(fetcher.calls(), 3);
        assert!(reader.kubetee_block().await.unwrap().is_some());
        assert_eq!(reader.high_water.revision().as_deref(), Some("2"));
    }

    struct QueueFetch {
        replies: Mutex<Vec<Result<Vec<u8>>>>,
        calls: AtomicUsize,
    }

    impl QueueFetch {
        fn new(replies: Vec<Result<Vec<u8>>>) -> Self {
            Self {
                replies: Mutex::new(replies),
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl RootFetch for QueueFetch {
        async fn fetch(&self) -> Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.replies.lock().unwrap().remove(0)
        }
    }
}
