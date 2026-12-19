//! Provider denylists, lease lookups and first observation times.
//! NEAR applies leased versions to a private copy of one report's allow-list.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, PoisonError, RwLock};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, FixedOffset, Utc};
use serde::de::{DeserializeSeed, Error as _, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::Instant;
use tracing::{info, warn};

use super::checkpoint::Approval;
use super::deployment::LeasedVersion;
use super::{blocking, evidence, Authenticated};

const PROVIDER: &str = "near";
pub(super) const KIND: &str = "near.compose.v1";
const KUBETEE_PROVIDER: &str = "kubetee";
pub(crate) const KUBETEE_KIND: &str = "kubetee.release.v1";
const WIRE_VERSION: u64 = 1;
const LIFETIME: Duration = Duration::from_secs(600);
/// How long after its first staging or start a compose version may run on leases.
const MAX_LEASED: u64 = 7 * 86400;
const MAX_LOOKUPS: usize = 16;
const RESPONSE_LIMIT: usize = 64 * 1024;
const RETRY_DELAY: Duration = Duration::from_millis(500);
const DENYLIST_REFRESH: Duration = Duration::from_secs(60);
const DENYLIST_RETRY: Duration = Duration::from_secs(5);
const FIRST_SEEN_PATH: &str = "/var/lib/gm-miner/tee-leases/first-seen.json";
const FIRST_SEEN_LIMIT: u64 = 8 * 1024 * 1024;
const MAX_FIRST_SEEN_ENTRIES: usize = 65_536;

/// A compose file path and its sha256.
type Identity = (String, String);
type Candidates = BTreeMap<Identity, Option<u64>>;
type Replicas = Vec<(String, Result<Authenticated>)>;
type LeaseReply = (String, String, String, Result<Option<Grant<LeasedVersion>>>);
type FirstSeenKey = (String, String, String);
type FirstSeenMemory = BTreeMap<FirstSeenKey, u64>;

#[derive(Default)]
pub(super) struct Coverage {
    identities: BTreeSet<String>,
    pub(super) until: Option<Instant>,
}

impl Coverage {
    pub(super) fn current(&self, client: &Client) -> bool {
        client.cached_denylist().is_ok_and(|denied| {
            self.identities
                .iter()
                .all(|value| !denied.contains(&(KIND.to_owned(), value.clone())))
        })
    }
}

#[derive(Clone, Copy)]
struct LeaseRead {
    started: Instant,
    wall: DateTime<Utc>,
    now: u64,
}

impl LeaseRead {
    fn capture(clock: impl FnOnce() -> DateTime<Utc>) -> Result<Self> {
        let started = Instant::now();
        let wall = clock();
        Ok(Self {
            started,
            wall,
            now: wall.timestamp().try_into()?,
        })
    }

    fn deadline(&self, expires_at: u64) -> Instant {
        let remaining = Duration::from_secs(expires_at.saturating_sub(self.now)).saturating_sub(
            Duration::from_nanos(u64::from(self.wall.timestamp_subsec_nanos())),
        );
        self.started + remaining
    }
}

pub(crate) struct Client {
    http: reqwest::Client,
    url: reqwest::Url,
    provider: String,
    denylist: AsyncMutex<DenylistCache>,
    last_denylist: StdMutex<Option<Arc<Denylist>>>,
    first_seen: Arc<FirstSeenStore>,
}

pub(crate) struct Grant<T> {
    pub scope: T,
    pub expires_at: u64,
    pub until: Instant,
}

impl Grant<Value> {
    fn near(self) -> Result<Grant<LeasedVersion>> {
        Ok(Grant {
            scope: LeasedVersion::parse(self.scope)?,
            expires_at: self.expires_at,
            until: self.until,
        })
    }
}

pub(crate) type Denylist = BTreeSet<(String, String)>;

#[derive(Default)]
struct DenylistCache {
    entries: Option<Arc<Denylist>>,
    refreshed_at: Option<Instant>,
    retry_at: Option<Instant>,
}

#[derive(Deserialize)]
struct DenylistResponse<'a> {
    version: u64,
    provider: String,
    generated_at: String,
    #[serde(borrow)]
    entries: Vec<&'a serde_json::value::RawValue>,
}

#[derive(Deserialize)]
struct DenylistEntry {
    kind: String,
    value: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FirstSeenEntry {
    provider: String,
    kind: String,
    value: String,
    first_seen: u64,
}

struct FirstSeenStore {
    path: Option<PathBuf>,
    memory: RwLock<FirstSeenMemory>,
}

impl FirstSeenStore {
    fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            memory: RwLock::default(),
        }
    }

    #[cfg(test)]
    fn record(
        &self,
        provider: &str,
        kind: &str,
        value: &str,
        observed: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<u64> {
        self.record_batch(provider, kind, [(value.to_owned(), observed)], now)?;
        self.first(provider, kind, value)
    }

    fn first(&self, provider: &str, kind: &str, value: &str) -> Result<u64> {
        let key = (provider.to_owned(), kind.to_owned(), value.to_owned());
        self.memory
            .try_read()
            .map_err(|_| anyhow::anyhow!("lease first-seen state is unavailable"))?
            .get(&key)
            .copied()
            .context("missing lease first-seen time")
    }

    fn record_batch(
        &self,
        provider: &str,
        kind: &str,
        observations: impl IntoIterator<Item = (String, DateTime<Utc>)>,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let mut updates = FirstSeenMemory::new();
        let mut invalid = None;
        for (value, observed) in observations {
            if observed > now {
                invalid = Some("lease first-seen time is in the future");
                continue;
            }
            let Ok(at) = u64::try_from(observed.timestamp()) else {
                invalid = Some("negative first-seen time");
                continue;
            };
            let key = (provider.to_owned(), kind.to_owned(), value);
            let first = updates.entry(key).or_insert(at);
            *first = (*first).min(at);
        }
        if !updates.is_empty() {
            let now = u64::try_from(now.timestamp())?;
            let mut memory = self.memory.write().unwrap_or_else(PoisonError::into_inner);
            // Keep each dated observation even if another date or the write fails.
            let merged = merge_dates(&mut memory, updates, now);
            if let Some(path) = self.path.as_deref() {
                Self::persist(path, &mut memory, now)?;
            }
            merged?;
        }
        if let Some(reason) = invalid {
            bail!(reason);
        }
        Ok(())
    }

    fn persist(path: &Path, memory: &mut FirstSeenMemory, now: u64) -> Result<()> {
        with_state_lock(path, || {
            let rows = read_first_seen(path)?;
            let mut stored = rows
                .into_iter()
                .map(|row| ((row.provider, row.kind, row.value), row.first_seen))
                .collect::<FirstSeenMemory>();
            let changed = memory
                .iter()
                .any(|(key, at)| stored.get(key).is_none_or(|old| at < old));
            let merged = merge_dates(&mut stored, memory.clone(), now);
            *memory = stored;
            if changed {
                let rows = memory
                    .iter()
                    .map(|((provider, kind, value), first_seen)| FirstSeenEntry {
                        provider: provider.clone(),
                        kind: kind.clone(),
                        value: value.clone(),
                        first_seen: *first_seen,
                    })
                    .collect::<Vec<_>>();
                write_first_seen(path, &rows)?;
            }
            merged
        })
    }
}

fn merge_dates(dates: &mut FirstSeenMemory, updates: FirstSeenMemory, now: u64) -> Result<()> {
    let mut future = false;
    for (key, at) in updates {
        let first = dates.entry(key).or_insert(at);
        // A clock change can put a previous observation ahead of this batch.
        // Save all earlier observations before refusing the current check.
        future |= *first > now && at <= now;
        *first = (*first).min(at);
    }
    ensure!(!future, "stored lease first-seen time is in the future");
    Ok(())
}

fn read_first_seen(path: &Path) -> Result<Vec<FirstSeenEntry>> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("read lease first-seen state {}", path.display()))
        }
    };
    let mut bytes = Vec::new();
    file.take(FIRST_SEEN_LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= FIRST_SEEN_LIMIT,
        "lease first-seen state is oversized"
    );
    let entries: Vec<FirstSeenEntry> =
        serde_json::from_slice(&bytes).context("decode lease first-seen state")?;
    ensure!(
        entries.len() <= MAX_FIRST_SEEN_ENTRIES,
        "lease first-seen state has too many identities"
    );
    ensure!(
        entries.windows(2).all(|pair| {
            (&pair[0].provider, &pair[0].kind, &pair[0].value)
                < (&pair[1].provider, &pair[1].kind, &pair[1].value)
        }),
        "lease first-seen state is not sorted and unique"
    );
    Ok(entries)
}

fn with_state_lock<T>(path: &Path, action: impl FnOnce() -> Result<T>) -> Result<T> {
    std::fs::create_dir_all(
        path.parent()
            .context("lease first-seen state has no parent directory")?,
    )?;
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

fn write_first_seen(path: &Path, entries: &[FirstSeenEntry]) -> Result<()> {
    static NEXT_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let bytes = serde_json::to_vec(entries)?;
    ensure!(
        entries.len() <= MAX_FIRST_SEEN_ENTRIES && bytes.len() as u64 <= FIRST_SEEN_LIMIT,
        "lease first-seen state is oversized"
    );
    let temporary = path.with_extension(format!(
        "tmp-{}",
        NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(&temporary, path)?;
    std::fs::File::open(
        path.parent()
            .context("lease first-seen state has no parent directory")?,
    )?
    .sync_all()?;
    Ok(())
}

impl Client {
    pub(crate) fn for_network(provider: &str) -> Result<Self> {
        ensure!(
            matches!(provider, PROVIDER | KUBETEE_PROVIDER),
            "unsupported TEE lease provider"
        );
        let network = crate::tee_root::measured_network()?;
        let origin = crate::tee_root::registry_origin(&network)?;
        let state_path = (provider == KUBETEE_PROVIDER).then(|| PathBuf::from(FIRST_SEEN_PATH));
        Self::build(provider, &origin, state_path)
    }

    fn build(provider: &str, registry: &reqwest::Url, state_path: Option<PathBuf>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Self {
            http,
            url: registry.join("/attestations/tee/lease")?,
            provider: provider.to_owned(),
            denylist: AsyncMutex::new(DenylistCache::default()),
            last_denylist: StdMutex::new(None),
            first_seen: Arc::new(FirstSeenStore::new(state_path)),
        })
    }

    #[cfg(test)]
    pub(super) fn with_empty_denylist() -> Result<Self> {
        let registry = reqwest::Url::parse("http://127.0.0.1:1/")?;
        let mut client = Self::build(PROVIDER, &registry, None)?;
        let entries = Arc::new(Denylist::new());
        client.denylist = AsyncMutex::new(DenylistCache {
            entries: Some(Arc::clone(&entries)),
            refreshed_at: Some(Instant::now()),
            retry_at: None,
        });
        *client
            .last_denylist
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(entries);
        Ok(client)
    }

    pub(crate) async fn denylist(&self) -> Result<Arc<Denylist>> {
        let mut cache = self.denylist.lock().await;
        let now = Instant::now();
        let current = cache.entries.clone();
        if cache.retry_at.is_some_and(|at| now < at) {
            return current.context("no valid provider denylist is available");
        }
        if current.is_some()
            && cache
                .refreshed_at
                .is_some_and(|at| now.duration_since(at) < DENYLIST_REFRESH)
        {
            return current.context("no valid provider denylist is available");
        }
        let result = match self.fetch_denylist().await {
            Err(_) if current.is_none() => {
                tokio::time::sleep(RETRY_DELAY).await;
                self.fetch_denylist().await
            }
            result => result,
        };
        match result {
            Ok(entries) => {
                let entries = Arc::new(entries);
                *self
                    .last_denylist
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&entries));
                cache.entries = Some(Arc::clone(&entries));
                cache.refreshed_at = Some(Instant::now());
                cache.retry_at = None;
                Ok(entries)
            }
            Err(error) => {
                cache.retry_at = Some(Instant::now() + DENYLIST_RETRY);
                warn!(provider = %self.provider, error = %format!("{error:#}"), "TEE denylist refresh failed");
                current.ok_or(error)
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn expire_denylist_for_test(&self) {
        let mut cache = self.denylist.lock().await;
        cache.refreshed_at = None;
        cache.retry_at = None;
    }

    pub(crate) fn cached_denylist(&self) -> Result<Arc<Denylist>> {
        self.last_denylist
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .context("no valid provider denylist is available")
    }

    async fn fetch_denylist(&self) -> Result<Denylist> {
        let url = self.url.join("/attestations/tee/denylist")?;
        let response = self
            .http
            .get(url)
            .query(&[("provider", self.provider.as_str())])
            .send()
            .await?
            .error_for_status()?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "unexpected denylist status {}",
            response.status()
        );
        let bytes = crate::upstream_proxy::read_bounded(
            response,
            RESPONSE_LIMIT,
            "TEE denylist response",
            None,
        )
        .await?;
        let reply: DenylistResponse =
            decode_object(std::str::from_utf8(&bytes)?).context("decode TEE denylist response")?;
        ensure!(
            reply.version == WIRE_VERSION,
            "unsupported TEE denylist wire version"
        );
        ensure!(
            reply.provider == self.provider,
            "TEE denylist names another provider"
        );
        lease_time(&reply.generated_at).context("TEE denylist generated_at")?;
        let mut entries = Denylist::new();
        for raw in reply.entries {
            let entry: DenylistEntry =
                decode_object(raw.get()).context("decode TEE denylist entry")?;
            ensure!(
                match (self.provider.as_str(), entry.kind.as_str()) {
                    (PROVIDER, KIND) => entry
                        .value
                        .split_once('@')
                        .is_some_and(|(path, sha)| valid_identity(path, sha)),
                    (KUBETEE_PROVIDER, KUBETEE_KIND) => {
                        crate::tee_root::is_lower_hex(&entry.value, 64)
                    }
                    _ => false,
                },
                "invalid TEE denylist identity"
            );
            let current = (entry.kind, entry.value);
            ensure!(
                entries.last().is_none_or(|old| old < &current),
                "TEE denylist entries are not sorted and unique"
            );
            entries.insert(current);
        }
        Ok(entries)
    }

    pub(crate) fn record_releases(
        &self,
        observations: impl IntoIterator<Item = (String, DateTime<Utc>)>,
        now: DateTime<Utc>,
    ) -> Result<()> {
        self.first_seen
            .record_batch(&self.provider, KUBETEE_KIND, observations, now)
    }

    pub(crate) fn first_seen(&self, kind: &str, value: &str) -> Result<u64> {
        self.first_seen.first(&self.provider, kind, value)
    }

    pub(crate) fn within_window(&self, kind: &str, value: &str, now: u64) -> bool {
        self.first_seen(kind, value)
            .is_ok_and(|first| (first..first.saturating_add(MAX_LEASED)).contains(&now))
    }

    pub(crate) async fn lookup_identity(
        &self,
        kind: &str,
        value: &str,
        first_seen: u64,
        clock: impl Fn() -> DateTime<Utc>,
    ) -> Result<Option<Grant<Value>>> {
        let now = clock();
        let now_seconds = u64::try_from(now.timestamp()).context("negative lease clock")?;
        if self.provider == KUBETEE_PROVIDER {
            ensure!(
                first_seen <= now_seconds,
                "lease first-seen time is in the future"
            );
        }
        let cap = first_seen
            .checked_add(MAX_LEASED)
            .context("lease cap overflow")?;
        if cap <= now_seconds {
            return Ok(None);
        }
        let request = || async {
            if u64::try_from(clock().timestamp()).is_ok_and(|at| at < cap) {
                self.request(kind, value).await
            } else {
                Ok(None)
            }
        };
        let body = if let Ok(body) = request().await {
            body
        } else {
            tokio::time::sleep(RETRY_DELAY).await;
            request().await?
        };
        let Some(body) = body else {
            return Ok(None);
        };
        let read_at = LeaseRead::capture(clock)?;
        if read_at.now >= cap || (self.provider == KUBETEE_PROVIDER && read_at.now < first_seen) {
            return Ok(None);
        }
        let provider = self.provider.clone();
        let kind = kind.to_owned();
        let value = value.to_owned();
        blocking(move || grant_scope(&body, &provider, &kind, &value, first_seen, read_at))
            .await
            .map(Some)
    }

    async fn request(&self, kind: &str, value: &str) -> Result<Option<Vec<u8>>> {
        let response = self
            .http
            .get(self.url.clone())
            .query(&[
                ("provider", self.provider.as_str()),
                ("kind", kind),
                ("value", value),
            ])
            .send()
            .await?;
        match response.status() {
            reqwest::StatusCode::NOT_FOUND => Ok(None),
            reqwest::StatusCode::OK => match crate::upstream_proxy::read_bounded(
                response,
                RESPONSE_LIMIT,
                "lease response",
                None,
            )
            .await
            {
                Ok(body) => Ok(Some(body)),
                Err(error) if error.is::<reqwest::Error>() => Err(error),
                Err(_) => Ok(None),
            },
            status => bail!("unexpected lease status {status}"),
        }
    }

    pub(super) async fn extend(
        &self,
        model: &'static str,
        pinned: &'static str,
        approval: &mut Arc<Approval>,
        replicas: Replicas,
    ) -> Result<(Replicas, Coverage)> {
        let denied = self.denylist().await?;
        let signed = Arc::clone(approval);
        let (replicas, unknown, mut coverage) = blocking(move || {
            let logs = replicas.iter().filter_map(|(_, result)| {
                let authenticated = result.as_ref().ok()?;
                Some((
                    authenticated.verified.instance_id.as_str(),
                    authenticated
                        .replica
                        .compose_manager_attestation
                        .actions
                        .as_slice(),
                ))
            });
            let (mut unknown, coverage) = unreviewed(&signed, model, logs);
            if replicas
                .iter()
                .any(|(key, result)| result.is_err() && evidence::presents_pinned(key, pinned))
            {
                unknown.clear();
            }
            Ok((replicas, unknown, coverage))
        })
        .await?;
        let (merged, until) = self
            .resolve(model, Arc::clone(approval), unknown, denied, Utc::now)
            .await;
        *approval = merged;
        coverage.until = until;
        Ok((replicas, coverage))
    }

    async fn resolve(
        &self,
        model: &str,
        approval: Arc<Approval>,
        unknown: Candidates,
        denied: Arc<Denylist>,
        clock: fn() -> DateTime<Utc>,
    ) -> (Arc<Approval>, Option<Instant>) {
        if unknown.is_empty() {
            return (approval, None);
        }
        if unknown.len() > MAX_LOOKUPS {
            warn!(
                model,
                limit = MAX_LOOKUPS,
                "NEAR replicas ran too many unreviewed compose versions to look up leases"
            );
            return (approval, None);
        }
        let Ok(window) = LeaseRead::capture(clock) else {
            return (approval, None);
        };
        let lookups = unknown.into_iter().filter_map(|((path, sha), first)| {
            let first_seen = first?;
            let identity = format!("{path}@{sha}");
            if !valid_identity(&path, &sha) || denied.contains(&(KIND.to_owned(), identity.clone()))
            {
                return None;
            }
            Some(async move {
                let grant = self
                    .lookup_identity(KIND, &identity, first_seen, clock)
                    .await
                    .and_then(|grant| grant.map(Grant::near).transpose());
                (path, sha, identity, grant)
            })
        });
        let replies = futures_util::future::join_all(lookups).await;
        self.finish_resolve(model, approval, window, replies, clock)
            .await
    }

    async fn finish_resolve(
        &self,
        model: &str,
        approval: Arc<Approval>,
        window: LeaseRead,
        replies: Vec<LeaseReply>,
        clock: fn() -> DateTime<Utc>,
    ) -> (Arc<Approval>, Option<Instant>) {
        let Ok(finished) = u64::try_from(clock().timestamp()) else {
            return (approval, None);
        };
        let finished = finished.max(window.now);
        let mut expires_at = approval
            .doc
            .expires
            .min(window.now.saturating_add(LIFETIME.as_secs()));
        let mut until = window.deadline(expires_at);
        let mut grants = Vec::new();
        for (path, sha, version, grant) in replies {
            match grant {
                Ok(Some(grant)) if grant.expires_at > finished => {
                    expires_at = expires_at.min(grant.expires_at);
                    until = until.min(grant.until);
                    info!(
                        model,
                        version,
                        expires_at = grant.expires_at,
                        "NEAR compose version leased"
                    );
                    grants.push((path, sha, grant.scope));
                }
                Ok(_) => info!(model, version, "NEAR compose version is not leased"),
                Err(error) => warn!(
                    model,
                    version,
                    error = %format!("{error:#}"),
                    "NEAR lease lookup failed"
                ),
            }
        }
        if grants.is_empty() || expires_at <= finished {
            return (approval, None);
        }
        // Count the time spent waiting for the whole batch as well.
        let until = until.min(window.deadline(expires_at));
        let signed = Arc::clone(&approval);
        let merged = blocking(move || {
            let mut doc = signed.doc.clone();
            doc.expires = expires_at;
            Ok(Approval {
                doc,
                deployments: signed.deployments.with_leases(grants),
            })
        })
        .await;
        match merged {
            Ok(merged) if Instant::now() < until => (Arc::new(merged), Some(until)),
            _ => (approval, None),
        }
    }
}

fn decode_object<'a, T: Deserialize<'a>>(raw: &'a str) -> Result<T> {
    ensure!(raw.trim_start().starts_with('{'), "expected a JSON object");
    Ok(serde_json::from_str(raw)?)
}

fn valid_identity(path: &str, sha: &str) -> bool {
    path.len() <= 256
        && path
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
        && crate::tee_root::is_lower_hex(sha, 64)
}

pub(super) fn version(action: &Value) -> Option<(&str, &str)> {
    match action["action"].as_str()? {
        "compose_up" | "compose_stage" => {
            Some((action["file"].as_str()?, action["file_sha256"].as_str()?))
        }
        _ => None,
    }
}

fn lease_time(raw: &str) -> Result<DateTime<FixedOffset>> {
    ensure!(
        raw.is_ascii() && matches!(raw.as_bytes().get(10), Some(b'T' | b't')),
        "invalid lease timestamp"
    );
    let time = DateTime::parse_from_rfc3339(raw)?;
    // Chrono accepts :60 in any minute and maps it to the preceding Unix second.
    ensure!(
        time.timestamp_subsec_nanos() < 1_000_000_000,
        "unsupported leap second in lease timestamp"
    );
    Ok(time)
}

fn action_time(action: &Value) -> Option<u64> {
    let time = lease_time(action["timestamp"].as_str()?).ok()?;
    time.timestamp().try_into().ok()
}

fn unreviewed<'a>(
    approval: &Approval,
    model: &str,
    logs: impl Iterator<Item = (&'a str, &'a [Value])>,
) -> (Candidates, Coverage) {
    let mut coverage = Coverage::default();
    let mut candidates = Candidates::new();
    let mut instances = BTreeSet::new();
    for (instance, actions) in logs {
        instances.insert(instance);
        for action in actions {
            let Some((path, sha)) = version(action) else {
                continue;
            };
            coverage.identities.insert(format!("{path}@{sha}"));
            if approval.deployments.reviews(path, sha) {
                continue;
            }
            let at = action_time(action);
            candidates
                .entry((path.to_owned(), sha.to_owned()))
                .and_modify(|first| *first = (*first).min(at))
                .or_insert(at);
        }
    }
    for view in &approval.doc.views {
        if view.model != model {
            continue;
        }
        for action in &view.history {
            if let Some((path, sha)) = version(action) {
                coverage.identities.insert(format!("{path}@{sha}"));
            }
        }
        if !instances.contains(view.instance.to_ascii_lowercase().as_str()) {
            continue;
        }
        for action in &view.history {
            let Some((path, sha)) = version(action) else {
                continue;
            };
            if let Some(first) = candidates.get_mut(&(path.to_owned(), sha.to_owned())) {
                *first = (*first).min(action_time(action));
            }
        }
    }
    (candidates, coverage)
}

// Extensions can contain valid JSON numbers outside the range of serde_json::Value.
#[derive(Clone, Copy)]
enum WireObject {
    Answer(bool),
    NearScope,
    KubeteeScope,
}

impl<'de> DeserializeSeed<'de> for WireObject {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, decoder: D) -> Result<Value, D::Error> {
        decoder.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for WireObject {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a lease object")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Value, M::Error> {
        let mut fields = serde_json::Map::new();
        while let Some(name) = map.next_key::<String>()? {
            let value = match (self, name.as_str()) {
                (Self::Answer(true), "scope") => map.next_value_seed(Self::NearScope)?,
                (Self::Answer(false), "scope") => map.next_value_seed(Self::KubeteeScope)?,
                (Self::Answer(_), "version" | "provider" | "kind" | "value" | "expires_at")
                | (Self::NearScope, "kind" | "services" | "containers" | "serving")
                | (Self::KubeteeScope, "measurement" | "host_data") => {
                    map.next_value::<crate::strict_json::UniqueValue>()?.0
                }
                (Self::KubeteeScope, _) => {
                    return Err(M::Error::custom("unexpected KubeTEE lease scope field"))
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
            };
            if fields.insert(name, value).is_some() {
                return Err(M::Error::custom("duplicate lease field"));
            }
        }
        Ok(Value::Object(fields))
    }
}

fn grant_scope(
    body: &[u8],
    provider: &str,
    kind: &str,
    value: &str,
    first_seen: u64,
    read: LeaseRead,
) -> Result<Grant<Value>> {
    let now = read.wall;
    ensure!(
        (provider == PROVIDER && kind == KIND)
            || (provider == KUBETEE_PROVIDER && kind == KUBETEE_KIND),
        "unsupported TEE lease identity kind"
    );
    let mut decoder = serde_json::Deserializer::from_str(std::str::from_utf8(body)?);
    let mut answer = WireObject::Answer(provider == PROVIDER)
        .deserialize(&mut decoder)
        .context("decode lease response")?;
    decoder.end()?;
    ensure!(
        answer["version"].as_u64() == Some(WIRE_VERSION),
        "missing or unsupported lease wire version"
    );
    ensure!(
        answer["provider"] == provider && answer["kind"] == kind && answer["value"] == value,
        "lease names another identity"
    );
    let raw = answer["expires_at"]
        .as_str()
        .context("invalid lease expiry")?;
    let end = lease_time(raw).context("lease expiry")?.with_timezone(&Utc);
    ensure!(end > now, "lease has expired");
    let first_cap = first_seen
        .checked_add(MAX_LEASED)
        .context("lease cap overflow")?;
    let cap = DateTime::from_timestamp(first_cap.try_into()?, 0)
        .context("lease cap is outside the timestamp range")?;
    let short_cap = now + LIFETIME;
    let expires_at = end.min(cap).min(short_cap).timestamp().try_into()?;
    let scope = answer["scope"].take();
    ensure!(scope.is_object(), "invalid lease scope");
    if provider == PROVIDER {
        ensure!(scope["kind"].is_string(), "invalid lease scope kind");
    }
    Ok(Grant {
        scope,
        expires_at,
        until: read.deadline(expires_at),
    })
}

#[cfg(test)]
fn grant(body: &[u8], value: &str, now: DateTime<Utc>) -> Result<Grant<LeasedVersion>> {
    let read = LeaseRead::capture(|| now)?;
    grant_scope(body, PROVIDER, KIND, value, read.now, read)?.near()
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test fixtures fail the test")]
pub(crate) mod tests {
    use super::*;
    use crate::near_verify::checkpoint::{self, Document, SCOPED_FORMAT};
    use crate::near_verify::deployment::Allowlist;
    use axum::extract::{Query, RawQuery};
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::Router;
    use serde_json::json;
    use sha2::{Digest as _, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    const MODEL: &str = "Qwen/Qwen3.8-27B";
    const NOW: u64 = 1_800_000_000;
    const SHA: &str = "aa00000000000000000000000000000000000000000000000000000000000000";
    const PATH: &str = "prod/new.yaml";

    #[test]
    fn first_seen_reads_do_not_wait_for_persistence() {
        let store = FirstSeenStore::new(None);
        let now = Utc::now();
        store
            .record_batch(
                KUBETEE_PROVIDER,
                KUBETEE_KIND,
                [("pair".to_owned(), now)],
                now,
            )
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let guard = store.memory.write().unwrap();
            scope.spawn(|| {
                let _ = tx.send(store.first(KUBETEE_PROVIDER, KUBETEE_KIND, "pair").is_err());
            });
            let refused = rx.recv_timeout(Duration::from_secs(2));
            drop(guard);
            assert!(refused.unwrap());
        });
    }

    fn value() -> String {
        format!("{PATH}@{SHA}")
    }

    fn scope() -> Value {
        json!({
            "kind": "serving",
            "services": ["proxy"],
            "serving": {MODEL: ["proxy"]},
            "later": true,
        })
    }

    fn answer(expires_at: u64) -> Value {
        lease_answer(&value(), &scope(), expires_at)
    }

    fn kubetee_value() -> String {
        let measurement = "11".repeat(48);
        let host_data = "22".repeat(32);
        hex::encode(Sha256::digest(
            format!("{measurement}:{host_data}").as_bytes(),
        ))
    }

    fn kubetee_answer(expires_at: u64) -> Value {
        let expires = DateTime::from_timestamp(i64::try_from(expires_at).unwrap(), 0).unwrap();
        json!({
            "version": WIRE_VERSION,
            "provider": KUBETEE_PROVIDER,
            "kind": KUBETEE_KIND,
            "value": kubetee_value(),
            "scope": {
                "measurement": "11".repeat(48),
                "host_data": "22".repeat(32),
            },
            "expires_at": expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        })
    }

    pub(in crate::near_verify) fn lease_answer(
        value: &str,
        scope: &Value,
        expires_at: u64,
    ) -> Value {
        let expires = DateTime::from_timestamp(i64::try_from(expires_at).unwrap(), 0).unwrap();
        json!({
            "version": 1,
            "provider": "near",
            "kind": KIND,
            "value": value,
            "scope": scope,
            "expires_at": expires.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            "server_time": "ignored",
        })
    }

    /// A client of a local registry serving `lease` at the lease path.
    pub(in crate::near_verify) async fn lease_client<H, T>(lease: H) -> Client
    where
        H: axum::handler::Handler<T, ()>,
        T: 'static,
    {
        lease_client_with_denylist(
            lease,
            json!({
                "version": 1,
                "provider": "near",
                "generated_at": Utc::now().to_rfc3339(),
                "entries": []
            }),
        )
        .await
    }

    async fn lease_client_with_denylist<H, T>(lease: H, denylist: Value) -> Client
    where
        H: axum::handler::Handler<T, ()>,
        T: 'static,
    {
        lease_client_for_provider(PROVIDER, lease, denylist).await
    }

    pub(crate) async fn lease_client_for_provider<H, T>(
        provider: &str,
        lease: H,
        denylist: Value,
    ) -> Client
    where
        H: axum::handler::Handler<T, ()>,
        T: 'static,
    {
        let app = Router::new()
            .route("/attestations/tee/lease", get(lease))
            .route(
                "/attestations/tee/denylist",
                get(move || async move { axum::Json(denylist.clone()) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            reqwest::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Client::build(provider, &url, None).unwrap()
    }

    fn approval() -> Arc<Approval> {
        let deployments = Allowlist::parse(
            &json!({
                "schema_version": 1,
                "network": "mainnet",
                "revision": 1,
                "compose_repo": "nearai/cvm-compose-files",
                "versions": {"prod/old.yaml": {"bb": {
                    "kind": "serving",
                    "services": ["proxy"],
                    "serving": {MODEL: ["proxy"]},
                }}},
                "targets": {MODEL: {"key_holders": ["proxy"]}},
            })
            .to_string(),
        )
        .unwrap();
        Arc::new(Approval {
            doc: Document {
                format: SCOPED_FORMAT.into(),
                policy: String::new(),
                allowlist: None,
                model: Some(MODEL.into()),
                issued: 0,
                expires: u64::MAX,
                views: vec![],
            },
            deployments,
        })
    }

    fn up(file: &str, sha: &str, at: u64) -> Value {
        let at = DateTime::from_timestamp(i64::try_from(at).unwrap(), 0).unwrap();
        json!({"action": "compose_up", "file": file, "file_sha256": sha, "timestamp": at.to_rfc3339()})
    }

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(i64::try_from(NOW).unwrap(), 0).unwrap()
    }

    async fn extend(
        client: &Client,
        signed: Arc<Approval>,
        replicas: &[Vec<Value>],
    ) -> (Arc<Approval>, Option<Instant>) {
        let logs = replicas.iter().map(|actions| ("i-1", actions.as_slice()));
        let (unknown, _) = unreviewed(&signed, MODEL, logs);
        client
            .resolve(MODEL, signed, unknown, Arc::new(Denylist::new()), now)
            .await
    }

    #[derive(Default)]
    struct Registry {
        replies: Mutex<Vec<(StatusCode, Value)>>,
        calls: AtomicUsize,
    }

    async fn serve(registry: Arc<Registry>) -> Client {
        lease_client(move |RawQuery(query): RawQuery| async move {
            registry.calls.fetch_add(1, Ordering::SeqCst);
            let query = query.unwrap_or_default();
            assert!(query.contains("provider=near"), "{query}");
            assert!(query.contains("kind=near.compose.v1"), "{query}");
            assert!(query.contains("value=prod%2Fnew.yaml%40aa00"), "{query}");
            let (status, body) = registry.replies.lock().unwrap().remove(0);
            (status, body.to_string())
        })
        .await
    }

    fn replying(replies: Vec<(StatusCode, Value)>) -> Arc<Registry> {
        Arc::new(Registry {
            replies: Mutex::new(replies),
            ..Registry::default()
        })
    }

    #[test]
    fn unknown_scope_fields_are_ignored_without_decoding_their_contents() {
        let mut body = answer(NOW + 600);
        body["scope"]["later"] = json!({"$serde_json::private::RawValue": true});
        assert!(grant(body.to_string().as_bytes(), &value(), now()).is_ok());
    }

    #[test]
    fn extension_numbers_need_not_fit_in_a_float() {
        for pointer in ["/server_time", "/scope/later"] {
            let mut body = answer(NOW + 600);
            *body.pointer_mut(pointer).unwrap() = json!("number");
            let with_number = |number| body.to_string().replace(r#""number""#, number);
            grant(with_number("1e400").as_bytes(), &value(), now()).unwrap();
            assert!(grant(with_number("1e").as_bytes(), &value(), now()).is_err());
        }
    }

    #[test]
    fn duplicate_known_fields_and_trailing_data_are_refused() {
        let body = answer(NOW + 600).to_string();
        for invalid in [
            body.replace(r#""version":"#, r#""versi\u006fn":1,"version":"#),
            body.replace(r#""services":"#, r#""services":[],"services":"#),
            body.replace(r#""serving":{"#, r#""serving":{"Qwen/Qwen3.8-27B":[],"#),
            format!("{body} null"),
        ] {
            assert!(
                grant(invalid.as_bytes(), &value(), now()).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn a_lease_is_accepted_only_for_the_requested_identity_within_its_ceilings() {
        let ok = |body: Value| grant(body.to_string().as_bytes(), &value(), now());
        let lease = ok(answer(NOW + 600)).unwrap();
        assert_eq!(lease.expires_at, NOW + 600);
        let long_lease = ok(answer(NOW + MAX_LEASED)).unwrap();
        assert_eq!(long_lease.expires_at, NOW + 600);

        let mut broken = Vec::new();
        for (field, replacement) in [
            ("version", json!(2)),
            ("version", json!(1.0)),
            ("version", json!("1")),
            ("version", Value::Null),
            ("provider", json!("kubetee")),
            ("kind", json!("near.compose.v2")),
            ("value", json!(format!("prod/other.yaml@{SHA}"))),
            ("expires_at", json!("2027-01-15T08:00:00")),
            ("expires_at", json!("2027-01-15T08:01:60Z")),
            (
                "scope",
                json!({"kind": "utility", "services": ["proxy"], "serving": {MODEL: ["proxy"]}}),
            ),
            (
                "scope",
                json!({"kind": "serving", "services": ["proxy"], "serving": {MODEL: ["engine"]}}),
            ),
            ("scope", json!({"kind": "other", "services": []})),
            ("scope", json!({"kind": {"utility": null}, "services": []})),
            ("scope", json!({"kind": "utility"})),
            ("scope", json!({"services": []})),
        ] {
            let mut body = answer(NOW + 600);
            body[field] = replacement;
            broken.push(body);
        }
        for name in [
            "version",
            "provider",
            "kind",
            "value",
            "scope",
            "expires_at",
        ] {
            let mut missing = answer(NOW + 600);
            missing.as_object_mut().unwrap().remove(name);
            broken.push(missing);
        }
        let mut invalid_expiry = answer(NOW + 600);
        invalid_expiry["expires_at"] = json!(invalid_expiry["expires_at"]
            .as_str()
            .unwrap()
            .replace(".000000Z", "\u{2212}00:00"));
        broken.push(invalid_expiry);
        let valid = answer(NOW + 600);
        broken.push(json!([
            1,
            PROVIDER,
            KIND,
            value(),
            scope(),
            valid["expires_at"]
        ]));
        broken.push(answer(NOW));
        for body in broken {
            assert!(ok(body.clone()).is_err(), "{body}");
        }
        assert!(grant(b"[]", &value(), now()).is_err());
    }

    fn test_replicas(id: &str, actions: Vec<Value>) -> Replicas {
        let raw: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/near/qwen3.8-27b-report.json"
        ))
        .unwrap();
        let mut replica: evidence::ModelAttestation =
            serde_json::from_value(raw["model_attestations"][0].clone()).unwrap();
        replica.compose_manager_attestation.actions = actions;
        let key = crate::near_verify::e2ee::tests::ModelSide::new(7).key();
        let verified = evidence::VerifiedReplica {
            key,
            instance_id: id.into(),
            compose_hash: String::new(),
            deployed: String::new(),
            expires_at: u64::MAX,
        };
        vec![(
            key.hex(),
            Ok(Authenticated {
                replica,
                verified,
                boot: String::new(),
            }),
        )]
    }

    #[tokio::test]
    async fn an_undated_stage_cannot_be_replaced_by_a_later_start() {
        let client = lease_client(|| async {
            axum::Json(answer(crate::tee_evidence::unix_now().unwrap() + 600))
        })
        .await;
        let now = crate::tee_evidence::unix_now().unwrap();
        let replicas = test_replicas(
            "one",
            vec![
                json!({"action":"compose_stage","file":PATH,"file_sha256":SHA}),
                up(PATH, SHA, now - 10),
            ],
        );
        let mut signed = approval();
        client
            .extend(MODEL, "", &mut signed, replicas)
            .await
            .unwrap();
        assert!(!signed.deployments.reviews(PATH, SHA));
    }

    #[test]
    fn kubetee_lease_cap_survives_store_recreation_and_shortens_long_grants() {
        let path = std::env::temp_dir().join(format!(
            "gm-kubetee-first-seen-test-{}-{}.json",
            std::process::id(),
            NOW
        ));
        let current = now();
        let current_seconds = u64::try_from(current.timestamp()).unwrap();
        let earliest = current_seconds - MAX_LEASED + 100;
        let later = current_seconds - 50;
        let observed =
            |seconds: u64| DateTime::from_timestamp(i64::try_from(seconds).unwrap(), 0).unwrap();
        let store = FirstSeenStore::new(Some(path.clone()));
        assert_eq!(
            store
                .record(
                    KUBETEE_PROVIDER,
                    KUBETEE_KIND,
                    &kubetee_value(),
                    observed(earliest),
                    current,
                )
                .unwrap(),
            earliest
        );
        let restarted = FirstSeenStore::new(Some(path.clone()));
        assert_eq!(
            restarted
                .record(
                    KUBETEE_PROVIDER,
                    KUBETEE_KIND,
                    &kubetee_value(),
                    observed(later),
                    current,
                )
                .unwrap(),
            earliest
        );
        let answer = kubetee_answer(NOW + 3600).to_string();
        let grant = grant_scope(
            answer.as_bytes(),
            KUBETEE_PROVIDER,
            KUBETEE_KIND,
            &kubetee_value(),
            earliest,
            LeaseRead::capture(|| current).unwrap(),
        )
        .unwrap();
        assert_eq!(grant.expires_at, earliest + MAX_LEASED);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(path.with_extension("lock")).unwrap();
    }

    #[test]
    fn kubetee_grants_match_the_requested_identity_and_ten_minute_limit() {
        let body = kubetee_answer(NOW + 3600).to_string();
        let first_seen = NOW - MAX_LEASED + 3600;
        let grant = grant_scope(
            body.as_bytes(),
            KUBETEE_PROVIDER,
            KUBETEE_KIND,
            &kubetee_value(),
            first_seen,
            LeaseRead::capture(now).unwrap(),
        )
        .unwrap();
        assert_eq!(grant.expires_at, NOW + 600);

        let mut wrong_value = kubetee_answer(NOW + 3600);
        wrong_value["value"] = "00".repeat(32).into();
        assert!(grant_scope(
            wrong_value.to_string().as_bytes(),
            KUBETEE_PROVIDER,
            KUBETEE_KIND,
            &kubetee_value(),
            first_seen,
            LeaseRead::capture(now).unwrap(),
        )
        .is_err());

        let mut wrong_provider = kubetee_answer(NOW + 3600);
        wrong_provider["provider"] = PROVIDER.into();
        assert!(grant_scope(
            wrong_provider.to_string().as_bytes(),
            KUBETEE_PROVIDER,
            KUBETEE_KIND,
            &kubetee_value(),
            first_seen,
            LeaseRead::capture(now).unwrap(),
        )
        .is_err());
    }

    pub(crate) async fn denying_after_refresh(provider: &'static str, value: String) -> Client {
        let calls = Arc::new(AtomicUsize::new(0));
        let kind = if provider == PROVIDER {
            KIND
        } else {
            KUBETEE_KIND
        };
        let app = Router::new().route("/attestations/tee/denylist",get(move || async move {
            let entries = if calls.fetch_add(1,Ordering::SeqCst) == 0 { vec![] } else {
                vec![json!({"kind":kind,"value":value})]
            };
            axum::Json(json!({"version":1,"provider":provider,"generated_at":Utc::now().to_rfc3339(),"entries":entries}))
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Client::build(provider, &url, None).unwrap()
    }

    #[tokio::test]
    async fn simultaneous_denylist_reads_share_one_refresh() {
        let client = denying_after_refresh(KUBETEE_PROVIDER, kubetee_value()).await;
        let (first, second) = tokio::join!(client.denylist(), client.denylist());
        let first = first.unwrap();
        let second = second.unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert!(client.cached_denylist().unwrap().is_empty());
        client.expire_denylist_for_test().await;
        assert_eq!(client.denylist().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn large_numeric_denylist_extensions_preserve_valid_entries() {
        let value = kubetee_value();
        let reply = format!(
            "{{\"version\":1,\"provider\":\"kubetee\",\"generated_at\":\"2026-12-01T00:00:00Z\",\
             \"extension\":1e400,\"entries\":[{{\"kind\":\"{KUBETEE_KIND}\",\"value\":\"{value}\",\"extra\":1e400}}]}}"
        );
        let app = Router::new().route(
            "/attestations/tee/denylist",
            get(move || async move { reply.clone() }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = Client::build(KUBETEE_PROVIDER, &url, None).unwrap();

        let denied = client.denylist().await.unwrap();
        assert!(denied.contains(&(KUBETEE_KIND.to_owned(), value)));
    }

    #[tokio::test]
    async fn replica_review_rechecks_the_denylist_after_a_lease_lookup() {
        let started = Arc::new(tokio::sync::Notify::new());
        let resume = Arc::new(tokio::sync::Notify::new());
        let waiting = Arc::clone(&started);
        let ready = Arc::clone(&resume);
        let denylist_calls = Arc::new(AtomicUsize::new(0));
        let denylist_count = Arc::clone(&denylist_calls);
        let denied_value = value();
        let app = Router::new()
            .route(
                "/attestations/tee/lease",
                get(move || {
                    let waiting = Arc::clone(&waiting);
                    let ready = Arc::clone(&ready);
                    async move {
                        waiting.notify_one();
                        ready.notified().await;
                        StatusCode::NOT_FOUND
                    }
                }),
            )
            .route(
                "/attestations/tee/denylist",
                get(move || {
                    let call = denylist_count.fetch_add(1, Ordering::SeqCst);
                    let entries = if call == 0 {
                        vec![]
                    } else {
                        vec![json!({"kind": KIND, "value": denied_value})]
                    };
                    async move {
                        axum::Json(json!({
                            "version": 1,
                            "provider": PROVIDER,
                            "generated_at": Utc::now().to_rfc3339(),
                            "entries": entries,
                        }))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = Client::build(PROVIDER, &url, None).unwrap();
        assert!(client.denylist().await.unwrap().is_empty());

        let at = crate::tee_evidence::unix_now().unwrap();
        let replicas = test_replicas("one", vec![up(PATH, SHA, at)]);
        let mut signed = approval();
        let review = client.extend(MODEL, "", &mut signed, replicas);
        tokio::pin!(review);
        let refresh = async {
            tokio::time::timeout(Duration::from_secs(3), started.notified())
                .await
                .unwrap();
            client.expire_denylist_for_test().await;
            let latest = client.denylist().await.unwrap();
            resume.notify_one();
            latest
        };
        let (result, latest) = tokio::join!(review, refresh);
        let (_, coverage) = result.unwrap();
        assert!(latest.contains(&(KIND.to_owned(), value())));
        assert!(!coverage.current(&client));
    }

    #[tokio::test]
    async fn invalid_denylist_reads_keep_the_last_valid_entries() {
        for provider in [PROVIDER, KUBETEE_PROVIDER] {
            let (kind, identity) = if provider == PROVIDER {
                (KIND, value())
            } else {
                (KUBETEE_KIND, kubetee_value())
            };
            let entry = (kind.to_owned(), identity.clone());
            let body = json!({"version":1,"provider":provider,"generated_at":now().to_rfc3339(),
                "entries":[{"kind":kind,"value":identity}]});
            let mut malformed = body.clone();
            malformed["entries"][0]["value"] = "invalid".into();
            let mut replies = vec![
                (StatusCode::OK, body),
                (StatusCode::OK, malformed),
                (StatusCode::OK, json!([1, provider, now().to_rfc3339(), []])),
                (
                    StatusCode::OK,
                    json!({"version":1,"provider":provider,"generated_at":now().to_rfc3339(),
                    "entries":[[kind,if provider==PROVIDER {format!("other@{}", "1".repeat(64))} else {"1".repeat(64)}]]}),
                ),
                (
                    StatusCode::PARTIAL_CONTENT,
                    json!({"version":1,"provider":provider,"generated_at":now().to_rfc3339(),"entries":[]}),
                ),
            ];
            replies.reverse();
            let queue = Arc::new(Mutex::new(replies));
            let app = Router::new().route(
                "/attestations/tee/denylist",
                get(move || async move {
                    let (status, reply) = queue.lock().unwrap().pop().unwrap();
                    (status, axum::Json(reply))
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap())
                .parse()
                .unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = Client::build(provider, &url, None).unwrap();
            for _ in 0..5 {
                assert!(client.denylist().await.unwrap().contains(&entry));
                let mut cache = client.denylist.lock().await;
                cache.refreshed_at = None;
                cache.retry_at = None;
            }
        }
    }

    #[tokio::test]
    async fn denylist_must_be_valid_before_it_can_be_used_and_matches_pair_identity() {
        let invalid = lease_client_with_denylist(
            || async { (StatusCode::NOT_FOUND, String::new()) },
            json!({"version": 1, "provider": "near", "generated_at": "bad", "entries": []}),
        )
        .await;
        assert!(invalid.denylist().await.is_err());
        assert!(invalid.cached_denylist().is_err());

        let identity = value();
        let valid = lease_client_with_denylist(
            || async { (StatusCode::NOT_FOUND, String::new()) },
            json!({
                "version": 1,
                "provider": "near",
                "generated_at": Utc::now().to_rfc3339(),
                "entries": [{"kind": KIND, "value": identity}],
            }),
        )
        .await;
        let denied = valid.denylist().await.unwrap();
        assert!(denied.contains(&(KIND.to_owned(), value())));
        assert!(!denied.contains(&(KIND.to_owned(), "another".to_owned())));
    }

    #[tokio::test]
    async fn kubetee_admission_waits_for_a_valid_provider_denylist() {
        let invalid = lease_client_for_provider(
            KUBETEE_PROVIDER,
            || async { (StatusCode::NOT_FOUND, String::new()) },
            json!({
                "version": WIRE_VERSION,
                "provider": KUBETEE_PROVIDER,
                "generated_at": "invalid",
                "entries": []
            }),
        )
        .await;
        assert!(invalid.denylist().await.is_err());
        assert!(invalid.cached_denylist().is_err());

        let valid = lease_client_for_provider(
            KUBETEE_PROVIDER,
            || async { (StatusCode::NOT_FOUND, String::new()) },
            json!({
                "version": WIRE_VERSION,
                "provider": KUBETEE_PROVIDER,
                "generated_at": Utc::now().to_rfc3339(),
                "entries": []
            }),
        )
        .await;
        assert!(valid.denylist().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_lease_adds_its_version_to_a_private_copy_bounded_by_its_deadlines() {
        let first = NOW - MAX_LEASED + 300;
        let registry = replying(vec![(StatusCode::OK, answer(NOW + 3600))]);
        let client = serve(Arc::clone(&registry)).await;
        let signed = approval();
        let mut stage = up(PATH, SHA, first);
        stage["action"] = json!("compose_stage");
        let replicas = [vec![up(PATH, SHA, NOW - 60)], vec![stage]];
        let started = Instant::now();
        let (merged, until) = extend(&client, Arc::clone(&signed), &replicas).await;
        assert!(merged.deployments.reviews(PATH, SHA));
        assert!(!signed.deployments.reviews(PATH, SHA));
        assert!(merged.deployments.reviews("prod/old.yaml", "bb"));
        assert_eq!(
            merged.doc.expires,
            first + MAX_LEASED,
            "the earliest deployment caps it"
        );
        assert_eq!(signed.doc.expires, u64::MAX);
        let origin = until
            .unwrap()
            .checked_sub(Duration::from_secs(300))
            .unwrap();
        assert!((started..=Instant::now()).contains(&origin));
        assert_eq!(registry.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_lease_never_outlives_ten_minutes_from_the_lookup() {
        let registry = replying(vec![(StatusCode::OK, answer(NOW + 3600))]);
        let client = serve(registry).await;
        let replicas = [vec![up(PATH, SHA, NOW - 60)]];
        let (merged, _) = extend(&client, approval(), &replicas).await;
        assert_eq!(merged.doc.expires, NOW + 600);
    }

    #[tokio::test]
    async fn the_earliest_of_several_leases_limits_the_entire_report() {
        let client = lease_client(|Query(query): Query<BTreeMap<String, String>>| async move {
            let identity = &query["value"];
            let lifetime = if *identity == value() { 30 } else { 90 };
            axum::Json(lease_answer(identity, &scope(), NOW + lifetime))
        })
        .await;
        let other = "prod/second.yaml";
        let replicas = [vec![up(PATH, SHA, NOW)], vec![up(other, SHA, NOW)]];
        let (merged, until) = extend(&client, approval(), &replicas).await;
        assert!(merged.deployments.reviews(PATH, SHA));
        assert!(merged.deployments.reviews(other, SHA));
        assert_eq!(merged.doc.expires, NOW + 30);
        assert!(until.unwrap() <= Instant::now() + Duration::from_secs(30));
    }

    #[tokio::test]
    async fn lookup_time_counts_against_short_leases_and_the_checkpoint() {
        for (lease, checkpoint) in [(20, 90), (90, 20)] {
            let client = serve(replying(vec![
                (StatusCode::SERVICE_UNAVAILABLE, Value::Null),
                (StatusCode::OK, answer(NOW + lease)),
            ]))
            .await;
            let mut signed = approval();
            Arc::get_mut(&mut signed).unwrap().doc.expires = NOW + checkpoint;
            let started = Instant::now();
            let (merged, until) = extend(&client, signed, &[vec![up(PATH, SHA, NOW)]]).await;
            assert!(started.elapsed() >= RETRY_DELAY);
            assert_eq!(merged.doc.expires, NOW + 20);
            let origin = until.unwrap().checked_sub(Duration::from_secs(20)).unwrap();
            assert!(origin >= started && origin.elapsed() >= RETRY_DELAY);
        }
    }

    #[tokio::test]
    async fn the_deployment_window_can_close_before_dispatch_or_during_a_request() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let clock = || {
            if CALLS.load(Ordering::SeqCst) == 0 {
                now()
            } else {
                now() + Duration::from_secs(2)
            }
        };
        let client = lease_client(|| async {
            CALLS.fetch_add(1, Ordering::SeqCst);
            axum::Json(answer(NOW + 600))
        })
        .await;

        for (cap, expected_calls) in [(NOW - 1, 0), (NOW + 1, 1)] {
            let first_seen = cap - MAX_LEASED;
            let grant = client
                .lookup_identity(KIND, &value(), first_seen, clock)
                .await
                .unwrap();
            assert!(grant.is_none());
            assert_eq!(CALLS.load(Ordering::SeqCst), expected_calls);
        }
    }

    #[tokio::test]
    async fn an_expired_answer_is_ignored_even_if_it_was_current_at_lookup_start() {
        static READS: AtomicUsize = AtomicUsize::new(0);
        let client = serve(replying(vec![(StatusCode::OK, answer(NOW + 1))])).await;
        let signed = approval();
        let unknown = Candidates::from([((PATH.into(), SHA.into()), Some(NOW))]);
        let (policy, until) = client
            .resolve(
                MODEL,
                Arc::clone(&signed),
                unknown,
                Arc::new(Denylist::new()),
                || {
                    if READS.fetch_add(1, Ordering::SeqCst) == 0 {
                        now()
                    } else {
                        now() + Duration::from_secs(1)
                    }
                },
            )
            .await;
        assert!(Arc::ptr_eq(&policy, &signed) && until.is_none());
    }

    #[tokio::test]
    async fn sixteen_lookups_run_concurrently_and_retry_transport_errors_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(MAX_LOOKUPS));
        let client = lease_client({
            let calls = Arc::clone(&calls);
            move || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                barrier.wait().await;
                axum::body::Body::from_stream(futures_util::stream::iter([Err::<String, _>(
                    std::io::Error::other("connection closed"),
                )]))
            }
        })
        .await;
        let actions = (0..MAX_LOOKUPS)
            .map(|i| up(PATH, &format!("{i:064x}"), NOW))
            .collect();
        let signed = approval();
        let (policy, until) = tokio::time::timeout(
            Duration::from_secs(5),
            extend(&client, Arc::clone(&signed), &[actions]),
        )
        .await
        .unwrap();
        assert!(Arc::ptr_eq(&policy, &signed) && until.is_none());
        assert_eq!(calls.load(Ordering::SeqCst), MAX_LOOKUPS * 2);
    }

    #[tokio::test]
    async fn a_refused_or_unreadable_lease_leaves_the_signed_policy() {
        for reply in [
            (
                StatusCode::NOT_FOUND,
                json!({"detail": "Identity is not leasable"}),
            ),
            (StatusCode::OK, json!({"version": 2})),
            (StatusCode::OK, json!("x".repeat(RESPONSE_LIMIT))),
        ] {
            let registry = replying(vec![reply, (StatusCode::OK, answer(NOW + 600))]);
            let client = serve(Arc::clone(&registry)).await;
            let signed = approval();
            let replicas = [vec![up(PATH, SHA, NOW - 60)]];
            let (policy, deadline) = extend(&client, Arc::clone(&signed), &replicas).await;
            assert!(Arc::ptr_eq(&policy, &signed));
            assert!(deadline.is_none());
            assert_eq!(registry.calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn a_failed_lookup_is_retried_once() {
        let failing = (StatusCode::INTERNAL_SERVER_ERROR, Value::Null);
        let registry = replying(vec![failing.clone(), (StatusCode::OK, answer(NOW + 600))]);
        let client = serve(Arc::clone(&registry)).await;
        let replicas = [vec![up(PATH, SHA, NOW - 60)]];
        let (policy, _) = extend(&client, approval(), &replicas).await;
        assert!(policy.deployments.reviews(PATH, SHA));

        let registry = replying(vec![failing.clone(), failing]);
        let client = serve(Arc::clone(&registry)).await;
        let (policy, deadline) = extend(&client, approval(), &replicas).await;
        assert!(!policy.deployments.reviews(PATH, SHA) && deadline.is_none());
        assert_eq!(registry.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn old_undated_or_too_many_versions_are_not_looked_up() {
        let mut undated = up(PATH, SHA, NOW);
        undated["timestamp"] = json!("yesterday");
        let mut malformed = up(PATH, SHA, NOW);
        malformed["timestamp"] = json!("2027-01-15T07:58:60Z");
        let many = (0..=MAX_LOOKUPS)
            .map(|index| up(PATH, &format!("{index:064x}"), NOW - 60))
            .collect();
        for actions in [
            vec![up(PATH, SHA, NOW - 60), up(PATH, SHA, NOW - MAX_LEASED - 1)],
            vec![up(PATH, SHA, NOW - 60), undated],
            vec![malformed, up(PATH, SHA, NOW)],
            vec![up(PATH, SHA, NOW - MAX_LEASED)],
            vec![up(PATH, "bad", NOW)],
            vec![up("../other", SHA, NOW)],
            many,
        ] {
            let registry = replying(vec![]);
            let client = serve(Arc::clone(&registry)).await;
            let signed = approval();
            let (policy, deadline) = extend(&client, Arc::clone(&signed), &[actions]).await;
            assert!(Arc::ptr_eq(&policy, &signed) && deadline.is_none());
            assert_eq!(registry.calls.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn signed_history_versions_and_reviewed_versions_are_handled() {
        let registry = replying(vec![]);
        let client = serve(Arc::clone(&registry)).await;
        let replicas = [vec![up("prod/old.yaml", "bb", NOW - 60)]];
        let (_, deadline) = extend(&client, approval(), &replicas).await;
        assert!(deadline.is_none());
        assert_eq!(registry.calls.load(Ordering::SeqCst), 0);

        let base = approval();
        let mut signed = Approval {
            doc: base.doc.clone(),
            deployments: base.deployments.clone(),
        };
        signed.doc.views.push(checkpoint::View {
            model: MODEL.into(),
            instance: "I-1".into(),
            key: String::new(),
            boot: String::new(),
            observed: NOW,
            visible: vec![],
            history: vec![up(PATH, SHA, NOW - MAX_LEASED - 1)],
        });
        let replicas = [vec![up(PATH, SHA, NOW - 60)]];
        let (_, deadline) = extend(&client, Arc::new(signed), &replicas).await;
        assert!(deadline.is_none(), "the signed history dates the version");
        assert_eq!(registry.calls.load(Ordering::SeqCst), 0);
    }
}
