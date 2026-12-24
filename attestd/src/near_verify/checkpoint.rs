//! GM observes each public NEAR deployment log before its seven-day window closes.
//! A signed observation can supply earlier actions only for the same measured TD.
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use chrono::DateTime;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::deployment::{Allowlist, PolicyUse, ALLOWLIST};
use super::evidence::QuoteFields;
use super::{NearTarget, TARGETS};

const TESTNET_URL: &str = "https://test-registry.saygm.com/attestations/near/checkpoint";
const URL: &str = "https://registry.saygm.com/attestations/near/checkpoint";
const PUBLIC_KEY: &str = "b7cea423a6d8c5d9b81e25016adf503cebfa9ad1fd5301ba5d4769981030008b";
pub(super) const FORMAT: &str = "gm-near-deployment-checkpoint-v1";
pub(super) const SCOPED_FORMAT: &str = "gm-near-deployment-checkpoint-v2";
pub(super) const TTL: u64 = 18 * 3600;
const WINDOW: u64 = 7 * 86400;
const LIMIT: usize = 512 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct View {
    pub model: String,
    pub instance: String,
    pub key: String,
    pub boot: String,
    pub observed: u64,
    /// Indices into the complete, ordered log that were present in the last report.
    pub visible: Vec<usize>,
    pub history: Vec<Value>,
}

impl View {
    pub fn is_for(&self, model: &str, instance: &str, boot: &str, key: &str) -> bool {
        self.model == model && self.instance == instance && self.boot == boot && self.key == key
    }

    fn valid_indices(&self) -> bool {
        self.visible
            .last()
            .is_some_and(|index| *index < self.history.len())
            && self.visible.windows(2).all(|pair| pair[0] < pair[1])
    }

    pub fn retain_witnesses(&mut self, witnesses: &BTreeSet<usize>) {
        let visible = std::mem::take(&mut self.visible);
        let history = std::mem::take(&mut self.history);
        for (index, action) in history.into_iter().enumerate() {
            if visible.binary_search(&index).is_ok() {
                self.visible.push(self.history.len());
            } else if !witnesses.contains(&index) {
                continue;
            }
            self.history.push(action);
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Document {
    pub format: String,
    pub policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowlist: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub issued: u64,
    pub expires: u64,
    pub views: Vec<View>,
}

impl Document {
    fn covers(&self, model: &str) -> bool {
        !self.views.is_empty() && self.views.iter().all(|view| view.model == model)
    }
}

pub(super) fn policy() -> String {
    hex::encode(Sha256::digest(ALLOWLIST))
}

pub(super) fn boot(model: &QuoteFields, manager: &QuoteFields) -> String {
    let mut digest = Sha256::new();
    for quote in [model, manager] {
        digest.update(quote.mr_config_id);
        digest.update(quote.mr_td);
        for register in quote.rt_mr {
            digest.update(register);
        }
    }
    hex::encode(digest.finalize())
}

/// Bind every reported field by digest while publishing only the fields the
/// deployment allowlist reads. Provider annotations stay with the raw archive.
pub(super) fn project(actions: &[Value]) -> Result<Vec<Value>> {
    actions
        .iter()
        .map(|action| {
            let original = action
                .as_object()
                .context("deployment action is not an object")?;
            let mut projected = serde_json::Map::new();
            for name in ["timestamp", "action", "file", "file_sha256", "services"] {
                if let Some(value) = original.get(name) {
                    projected.insert(name.to_owned(), value.clone());
                }
            }
            projected.insert(
                "digest".to_owned(),
                Value::String(hex::encode(Sha256::digest(
                    super::evidence::canonical_json(std::slice::from_ref(action))?,
                ))),
            );
            Ok(Value::Object(projected))
        })
        .collect()
}

fn timestamp(action: &Value) -> Result<u64> {
    let date = action["timestamp"]
        .as_str()
        .context("missing action timestamp")?;
    Ok(DateTime::parse_from_rfc3339(date)?.timestamp().try_into()?)
}

impl View {
    /// The overlapping observations share a manager lifetime and preserve
    /// every recent entry in order. New events extend the tail.
    pub fn advance(&self, current: &[Value], now: u64) -> Result<Self> {
        ensure!(
            now >= self.observed && now - self.observed < WINDOW / 2,
            "checkpoint observation gap"
        );
        let previous_start =
            super::deployment::lifetime_start(&self.history).map(|(_, action)| action);
        ensure!(
            previous_start.is_some()
                && previous_start
                    == super::deployment::lifetime_start(current).map(|(_, action)| action),
            "compose-manager start changed"
        );
        let visible = self.overlap(current, now)?;
        let mut next = Self {
            visible,
            observed: now,
            ..self.clone()
        };
        let position = next.visible.len();
        for action in &current[position..] {
            let t = timestamp(action)?;
            ensure!(
                t >= self.observed.saturating_sub(60) && t <= now.saturating_add(60),
                "new action outside observation interval"
            );
            ensure!(
                super::deployment::lifetime_start(std::slice::from_ref(action)).is_none()
                    && !self.history.contains(action),
                "replayed action or changed manager"
            );
            ensure!(
                next.history
                    .last()
                    .is_none_or(|last| timestamp(last).is_ok_and(|old| old <= t)),
                "action order regressed"
            );
            next.visible.push(next.history.len());
            next.history.push(action.clone());
        }
        Ok(next)
    }

    fn overlap(&self, current: &[Value], now: u64) -> Result<Vec<usize>> {
        let mut visible = Vec::new();
        let mut position = 0;
        for &index in &self.visible {
            let previous = self
                .history
                .get(index)
                .context("invalid checkpoint action index")?;
            if current.get(position) == Some(previous) {
                visible.push(index);
                position += 1;
            } else {
                ensure!(
                    timestamp(previous)?.saturating_add(WINDOW) < now,
                    "recent compose-manager action disappeared or moved"
                );
            }
        }
        ensure!(
            !visible.is_empty(),
            "no ordered overlap with prior compose-manager report"
        );
        Ok(visible)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signature: String,
}

pub(super) fn check_envelope_size(payload: &str) -> Result<()> {
    // The registry serves the JSON payload as a string alongside a hex signature.
    let envelope = serde_json::json!({"payload":payload,"signature":"0".repeat(128)});
    ensure!(
        serde_json::to_vec(&envelope)?.len() <= LIMIT,
        "oversized checkpoint envelope"
    );
    Ok(())
}

fn verify(
    raw: &[u8],
    key: &VerifyingKey,
    now: u64,
    purpose: PolicyUse,
) -> Result<(Document, Option<Allowlist>)> {
    ensure!(raw.len() <= LIMIT, "oversized checkpoint");
    let envelope: Envelope = serde_json::from_slice(raw)?;
    let signature =
        crate::tee_evidence::decode_hex::<64>(&envelope.signature, "checkpoint signature")?;
    let sig = Signature::from_bytes(&signature);
    key.verify_strict(envelope.payload.as_bytes(), &sig)
        .context("invalid GM checkpoint signature")?;
    let doc: Document = serde_json::from_str(&envelope.payload)?;
    let max_age = match purpose {
        PolicyUse::Current => TTL,
        PolicyUse::Predecessor => 3 * 86400,
    };
    validate_observations(&doc, now, max_age)?;
    let deployments = verify_policy(&doc, purpose)?;
    Ok((doc, deployments))
}

fn validate_observations(doc: &Document, now: u64, max_age: u64) -> Result<()> {
    ensure!(
        doc.issued <= now
            && now - doc.issued < max_age
            && doc.expires.checked_sub(doc.issued) == Some(TTL),
        "checkpoint outside its validity interval"
    );
    let mut unique = HashSet::new();
    for view in &doc.views {
        ensure!(
            view.observed <= doc.issued
                && doc.issued - view.observed < 1800
                && view.valid_indices()
                && unique.insert((&view.model, &view.instance)),
            "invalid or duplicated checkpoint view"
        );
    }
    Ok(())
}

fn verify_policy(doc: &Document, purpose: PolicyUse) -> Result<Option<Allowlist>> {
    match (&doc.model, &doc.allowlist) {
        (None, None) => {
            ensure!(
                doc.format == FORMAT && doc.policy == policy(),
                "checkpoint verification policy differs"
            );
            Ok(None)
        }
        (Some(model), Some(raw)) => {
            ensure!(
                doc.format == SCOPED_FORMAT
                    && super::target_for_model(model).is_some()
                    && doc.policy == hex::encode(Sha256::digest(raw))
                    && doc.covers(model),
                "checkpoint verification policy differs"
            );
            let deployments = Allowlist::reviewed(raw, purpose)
                .map_err(|_| anyhow::anyhow!("checkpoint verification policy differs"))?;
            Ok(Some(deployments))
        }
        _ => bail!("checkpoint verification policy differs"),
    }
}

fn authority() -> Result<VerifyingKey> {
    Ok(VerifyingKey::from_bytes(&crate::tee_evidence::decode_hex(
        PUBLIC_KEY,
        "GM checkpoint key",
    )?)?)
}

pub(super) fn decode(raw: &[u8], now: u64) -> Result<(Document, Option<u64>)> {
    let (doc, deployments) = verify(raw, &authority()?, now, PolicyUse::Predecessor)?;
    Ok((doc, deployments.as_ref().map(Allowlist::revision)))
}

#[derive(Default)]
struct Cache {
    latest: Option<Arc<Approval>>,
    refresh_at: Option<Instant>,
    retry_at: Option<Instant>,
}

impl Cache {
    fn valid(&self, now: u64) -> Option<Arc<Approval>> {
        self.latest
            .as_ref()
            .filter(|a| a.doc.issued <= now && now < a.doc.expires)
            .cloned()
    }

    fn accept(&mut self, candidate: Approval) {
        if self.latest.as_ref().is_none_or(|old| {
            candidate.doc.issued > old.doc.issued
                && (candidate.deployments.revision() > old.deployments.revision()
                    || candidate.doc.policy == old.doc.policy)
        }) {
            self.latest = Some(Arc::new(candidate));
        }
    }
}

pub(super) struct Approval {
    pub doc: Document,
    pub deployments: Allowlist,
}

pub(super) struct Reader {
    http: reqwest::Client,
    file: Option<PathBuf>,
    cache: [Mutex<Cache>; TARGETS.len()],
    url: reqwest::Url,
    key: VerifyingKey,
}

impl Reader {
    pub fn new(file: Option<PathBuf>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Self {
            http,
            file,
            cache: Default::default(),
            url: {
                let default = match std::env::var("GM_NETWORK").as_deref() {
                    Ok("testnet") => TESTNET_URL,
                    Ok("mainnet") | Err(std::env::VarError::NotPresent) => URL,
                    _ => anyhow::bail!("unknown GM network for NEAR checkpoints"),
                };
                let url = reqwest::Url::parse(
                    &std::env::var("GM_NEAR_CHECKPOINT_URL").unwrap_or_else(|_| default.to_owned()),
                )?;
                ensure!(
                    url.scheme() == "https",
                    "NEAR checkpoint distribution requires HTTPS"
                );
                url
            },
            key: authority()?,
        })
    }

    pub(super) fn registry(&self) -> &reqwest::Url {
        &self.url
    }

    #[cfg(test)]
    pub(super) fn with_fixture_policy(deployments: &Allowlist) -> Result<Self> {
        let mut reader = Self::new(None)?;
        for target in TARGETS {
            let approval = Approval {
                doc: Document {
                    format: SCOPED_FORMAT.into(),
                    model: Some(target.model.into()),
                    allowlist: None,
                    policy: String::new(),
                    issued: 0,
                    expires: u64::MAX,
                    views: vec![],
                },
                deployments: deployments.clone(),
            };
            reader.cache[target.slot] = Mutex::new(Cache {
                latest: Some(Arc::new(approval)),
                refresh_at: None,
                retry_at: None,
            });
        }
        Ok(reader)
    }

    async fn fetch(&self, target: NearTarget) -> Result<Vec<u8>> {
        if let Some(path) = &self.file {
            let path = path.join(format!("{}.json", target.checkpoint));
            return super::blocking(move || read_file(&path)).await;
        }
        let response = self
            .http
            .get(self.url.clone())
            .query(&[("model", target.model)])
            .send()
            .await?
            .error_for_status()?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "unexpected checkpoint status {}",
            response.status()
        );
        crate::upstream_proxy::read_bounded(response, LIMIT, "checkpoint response", None).await
    }

    async fn load(&self, target: NearTarget, clock: impl Fn() -> Result<u64>) -> Result<Approval> {
        let bytes = self.fetch(target).await?;
        let now = clock()?;
        let key = self.key;
        super::blocking(move || {
            let (doc, deployments) = verify(&bytes, &key, now, PolicyUse::Current)?;
            ensure!(
                doc.model.as_deref() == Some(target.model),
                "checkpoint belongs to another model"
            );
            let deployments = deployments.context("missing reviewed policy")?;
            Ok(Approval { doc, deployments })
        })
        .await
    }

    pub async fn current(&self, target: NearTarget) -> Result<Arc<Approval>> {
        self.read(target, crate::tee_evidence::unix_now).await
    }

    async fn read(
        &self,
        target: NearTarget,
        clock: impl Fn() -> Result<u64>,
    ) -> Result<Arc<Approval>> {
        let mut cache = self.cache[target.slot].lock().await;
        let current = cache.valid(clock()?);
        if cache.retry_at.is_some_and(|at| Instant::now() < at) {
            return current.context("GM checkpoint refresh pending");
        }
        if let Some(approval) = current {
            if cache.refresh_at.is_none_or(|at| Instant::now() < at) {
                return Ok(approval);
            }
        }
        // A cancelled fetch also consumes this model's retry interval.
        cache.retry_at = Some(Instant::now() + super::REFRESH_BACKOFF);
        let loaded = self.load(target, &clock).await;
        cache.refresh_at = Some(Instant::now() + Duration::from_secs(60));
        let error = match loaded {
            Ok(candidate) => {
                cache.accept(candidate);
                None
            }
            Err(error) => Some(error),
        };
        if let Some(approval) = cache.valid(clock()?) {
            cache.retry_at = None;
            return Ok(approval);
        }
        cache.retry_at = Some(Instant::now() + super::REFRESH_BACKOFF);
        Err(error.unwrap_or_else(|| {
            anyhow::anyhow!("no current authenticated GM deployment checkpoint")
        }))
    }

    #[cfg(test)]
    async fn at(&self, target: NearTarget, now: u64) -> Result<Arc<Approval>> {
        self.read(target, || Ok(now)).await
    }
}

pub(super) fn read_file(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(u64::try_from(LIMIT)? + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= LIMIT, "oversized checkpoint file");
    Ok(bytes)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test fixtures fail the test")]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::json;

    fn action(kind: &str, at: u64) -> Value {
        json!({
            "action": kind,
            "timestamp": DateTime::from_timestamp(i64::try_from(at).unwrap(), 0)
                .unwrap()
                .to_rfc3339()
        })
    }

    fn view(history: Vec<Value>, observed: u64) -> View {
        View {
            model: "chat".into(),
            instance: "instance".into(),
            key: "key".into(),
            boot: "boot".into(),
            visible: (0..history.len()).collect(),
            history,
            observed,
        }
    }

    #[test]
    fn reconciliation_preserves_pruned_actions_and_requires_recent_overlap() {
        let now = 2 * WINDOW;
        let start = action("compose_manager_started", 1);
        let deploy = action("compose_up", 2);
        let recent = action("compose_stage", now - 20);
        let stop = action("compose_down", now);
        let old = view(
            vec![start.clone(), deploy.clone(), recent.clone()],
            now - 10,
        );
        let next = old
            .advance(&[start.clone(), recent.clone(), stop.clone()], now)
            .unwrap();
        assert_eq!(next.visible, [0, 2, 3]);
        assert_eq!(
            next.history,
            [start.clone(), deploy, recent.clone(), stop.clone()]
        );
        assert!(next
            .advance(&[start.clone(), recent.clone()], now + 120)
            .is_err());
        for (actions, at) in [
            (vec![start.clone(), stop], now),
            (vec![recent.clone(), start.clone()], now),
            (
                vec![action("compose_manager_started", now), recent.clone()],
                now,
            ),
            (vec![start.clone(), recent.clone()], now + WINDOW),
            (vec![start, recent, action("compose_down", 7)], now),
        ] {
            assert!(old.advance(&actions, at).is_err(), "{actions:?} at {at}");
        }
    }

    #[test]
    fn signed_checkpoint_enforces_authority_policy_and_clock() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let doc = Document {
            format: FORMAT.into(),
            model: None,
            allowlist: None,
            policy: policy(),
            issued: 100,
            expires: 100 + TTL,
            views: vec![],
        };
        let payload = serde_json::to_string(&doc).unwrap();
        let sig = hex::encode(key.sign(payload.as_bytes()).to_bytes());
        let raw = serde_json::to_vec(&json!({"payload":payload,"signature":sig})).unwrap();
        assert!(verify(&raw, &key.verifying_key(), 101, PolicyUse::Current).is_ok());
        assert!(verify(&raw, &key.verifying_key(), 99, PolicyUse::Current).is_err());
        assert!(verify(&raw, &key.verifying_key(), 100 + TTL, PolicyUse::Current).is_err());
        assert!(verify(
            &raw,
            &SigningKey::from_bytes(&[17; 32]).verifying_key(),
            101,
            PolicyUse::Current
        )
        .is_err());
        let tampered =
            serde_json::to_vec(&json!({"payload":payload.replace("100,", "101,"),"signature":sig}))
                .unwrap();
        assert!(verify(&tampered, &key.verifying_key(), 101, PolicyUse::Current).is_err());
        let payload = payload.replace(&policy(), "another-policy");
        let sig = hex::encode(key.sign(payload.as_bytes()).to_bytes());
        let raw = serde_json::to_vec(&json!({"payload":payload,"signature":sig})).unwrap();
        assert!(verify(&raw, &key.verifying_key(), 101, PolicyUse::Current).is_err());
    }

    fn signed_model(key: &SigningKey, issued: u64) -> Vec<u8> {
        let doc = Document {
            format: SCOPED_FORMAT.into(),
            model: Some(TARGETS[0].model.into()),
            allowlist: Some(ALLOWLIST.into()),
            policy: policy(),
            issued,
            expires: issued + TTL,
            views: vec![View {
                model: TARGETS[0].model.into(),
                ..view(vec![action("compose_up", issued)], issued)
            }],
        };
        let payload = serde_json::to_string(&doc).unwrap();
        let signature = hex::encode(key.sign(payload.as_bytes()).to_bytes());
        serde_json::to_vec(&json!({"payload":payload,"signature":signature})).unwrap()
    }

    #[test]
    fn a_signed_earlier_revision_supplies_history_only() {
        let key = SigningKey::from_bytes(&[41; 32]);
        let envelope: Envelope = serde_json::from_slice(&signed_model(&key, 100)).unwrap();
        let mut doc: Document = serde_json::from_str(&envelope.payload).unwrap();
        let mut policy: Value = serde_json::from_str(ALLOWLIST).unwrap();
        let earlier = super::super::deployment::compiled().unwrap().revision() - 1;
        policy["revision"] = earlier.into();
        let raw = policy.to_string();
        doc.policy = hex::encode(Sha256::digest(&raw));
        doc.allowlist = Some(raw);
        let payload = serde_json::to_string(&doc).unwrap();
        let signature = hex::encode(key.sign(payload.as_bytes()).to_bytes());
        let bytes = serde_json::to_vec(&json!({"payload":payload,"signature":signature})).unwrap();
        let public = key.verifying_key();
        assert!(verify(&bytes, &public, 101, PolicyUse::Current).is_err());
        let (previous, list) = verify(&bytes, &public, 101, PolicyUse::Predecessor).unwrap();
        assert_eq!(previous.views.len(), 1);
        assert_eq!(list.unwrap().revision(), earlier);
    }

    #[tokio::test]
    async fn registry_bootstrap_recovers_after_a_404_and_keeps_models_separate() {
        use axum::{http::StatusCode, routing::get, Router};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let key = SigningKey::from_bytes(&[41; 32]);
        let body = signed_model(&key, 100);
        let available = Arc::new(AtomicBool::new(false));
        let published = available.clone();
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = hits.clone();
        let app = Router::new().route(
            "/",
            get(move || {
                requests.fetch_add(1, Ordering::SeqCst);
                let result = if published.load(Ordering::SeqCst) {
                    Ok(body.clone())
                } else {
                    Err(StatusCode::NOT_FOUND)
                };
                async move { result }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut reader = Reader::new(None).unwrap();
        reader.url = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        reader.key = key.verifying_key();
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let burst =
            futures_util::future::join_all((0..12).map(|_| reader.at(TARGETS[0], 99))).await;
        assert!(burst.iter().all(Result::is_err));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        available.store(true, Ordering::SeqCst);
        assert!(reader.at(TARGETS[0], 100).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        tokio::time::pause();
        tokio::time::advance(super::super::REFRESH_BACKOFF).await;
        tokio::time::resume();
        assert!(reader.at(TARGETS[0], 100).await.is_ok());
        assert!(reader.at(TARGETS[1], 100).await.is_err());
        available.store(false, Ordering::SeqCst);
        assert!(reader.at(TARGETS[0], 100 + TTL).await.is_err());
        assert!(reader.at(TARGETS[0], 101 + TTL).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        server.abort();
    }

    #[tokio::test]
    async fn cancellation_keeps_the_retry_interval() {
        use axum::{routing::get, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = hits.clone();
        let (started, mut observed) = tokio::sync::mpsc::channel(1);
        let app = Router::new().route(
            "/",
            get(move || {
                let first = requests.fetch_add(1, Ordering::SeqCst) == 0;
                let started = started.clone();
                async move {
                    if first {
                        started.send(()).await.unwrap();
                        std::future::pending::<()>().await;
                    }
                    axum::http::StatusCode::NOT_FOUND
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut reader = Reader::new(None).unwrap();
        reader.url = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        tokio::select! {
            _ = reader.current(TARGETS[0]) => unreachable!("fetch should still be pending"),
            result = observed.recv() => result.unwrap(),
        }
        assert!(reader.current(TARGETS[0]).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        tokio::time::pause();
        tokio::time::advance(super::super::REFRESH_BACKOFF).await;
        tokio::time::resume();
        assert!(reader.current(TARGETS[0]).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        server.abort();
    }

    #[test]
    fn candidate_limit_includes_registry_encoding() {
        assert!(check_envelope_size(&"x".repeat(LIMIT / 2)).is_ok());
        assert!(check_envelope_size(&"\"".repeat(LIMIT / 2)).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn running_reader_renews_without_restart_and_rejects_rollback_and_expiry() {
        let key = SigningKey::from_bytes(&[41; 32]);
        let file = std::env::temp_dir().join(format!(
            "gm-near-reader-{}",
            hex::encode(crate::tee_evidence::random_bytes::<32>())
        ));
        let mut reader = Reader::new(Some(file.clone())).unwrap();
        reader.key = key.verifying_key();
        let write = |issued| {
            std::fs::write(file.join("qwen.json"), signed_model(&key, issued)).unwrap();
        };
        std::fs::create_dir(&file).unwrap();
        assert!(reader.at(TARGETS[0], 95).await.is_err());
        tokio::time::advance(super::super::REFRESH_BACKOFF).await;
        write(100);
        assert_eq!(reader.at(TARGETS[0], 100).await.unwrap().doc.issued, 100);
        write(170);
        tokio::time::advance(Duration::from_secs(70)).await;
        assert_eq!(reader.at(TARGETS[0], 170).await.unwrap().doc.issued, 170);
        write(100);
        tokio::time::advance(Duration::from_secs(70)).await;
        assert_eq!(reader.at(TARGETS[0], 240).await.unwrap().doc.issued, 170);
        tokio::time::advance(Duration::from_secs(TTL - 71)).await;
        assert_eq!(
            reader.at(TARGETS[0], 169 + TTL).await.unwrap().doc.issued,
            170
        );
        write(170 + TTL);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            reader.at(TARGETS[0], 170 + TTL).await.unwrap().doc.issued,
            170 + TTL
        );
        std::fs::remove_dir_all(file).unwrap();
        tokio::time::advance(Duration::from_secs(70)).await;
        assert!(reader.at(TARGETS[0], 170 + 2 * TTL).await.is_err());
    }

    #[test]
    fn pruning_keeps_both_a_retiring_down_and_its_earlier_up() {
        let model = "example/model";
        let policy = json!({
            "schema_version": 1,
            "network": "mainnet",
            "revision": 1,
            "compose_repo": "nearai/cvm-compose-files",
            "versions": {
                "prod/pack.yaml": {
                    "a1": {
                        "kind": "serving",
                        "services": ["proxy", "proxy-glm"],
                        "serving": {(model): ["proxy-glm"]}
                    },
                    "b2": {
                        "kind": "serving",
                        "services": ["proxy", "proxy-glm"],
                        "serving": {(model): ["proxy"]}
                    }
                }
            },
            "targets": {(model): {"key_holders": ["proxy", "proxy-glm"]}}
        });
        let list = super::super::deployment::Allowlist::parse(&policy.to_string()).unwrap();
        let history = vec![
            action("compose_manager_started", 1),
            // Only the second up serves the model through proxy-glm.
            json!({
                "action": "compose_up",
                "file": "prod/pack.yaml",
                "file_sha256": "b2",
                "services": ["proxy-glm"]
            }),
            json!({
                "action": "compose_up",
                "file": "prod/pack.yaml",
                "file_sha256": "a1",
                "services": ["proxy-glm"]
            }),
            json!({
                "action": "compose_down",
                "file": "prod/pack.yaml",
                "services": ["proxy-glm"]
            }),
            json!({
                "action": "compose_up",
                "file": "prod/pack.yaml",
                "file_sha256": "b2",
                "services": ["proxy"]
            }),
        ];
        let mut checkpoint = View {
            model: model.into(),
            instance: "instance".into(),
            key: "key".into(),
            boot: "boot".into(),
            observed: 10,
            // Both earlier ups and the down have rotated out of the report.
            visible: vec![0, 4],
            history,
        };
        let (_, witnesses) = list
            .check_lifetime_and_witnesses(&checkpoint.history, model)
            .unwrap();
        checkpoint.retain_witnesses(&witnesses);
        assert_eq!(checkpoint.history[1]["file_sha256"], "a1");
        assert_eq!(
            list.check_live(&checkpoint.history, model).unwrap(),
            "prod/pack.yaml@b2"
        );
    }

    #[test]
    fn production_retention_fixture_keeps_a_later_retirement() {
        let report: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/near/qwen3.8-27b-report.json"
        ))
        .unwrap();
        let raw = report["model_attestations"][0]["compose_manager_attestation"]["actions"]
            .as_array()
            .unwrap();
        let actions = project(raw).unwrap();
        assert!(actions.iter().all(|a| a.get("image").is_none()
            && a.get("tag").is_none()
            && a.get("digest").is_some()));
        let before = 1_796_910_827;
        let after = before + 86400;
        let previous = view(actions.clone(), before);
        let mut live = actions
            .iter()
            .filter(|a| {
                timestamp(a).unwrap() + WINDOW >= after || a["action"] == "compose_manager_started"
            })
            .cloned()
            .collect::<Vec<_>>();
        let list = super::super::deployment::compiled().unwrap();
        let model = super::super::TARGETS[0].model;
        assert!(list
            .check(&live, model)
            .unwrap_err()
            .is::<super::super::deployment::MissingDeployment>());
        let updated = previous.advance(&live, after).unwrap();
        assert!(list.check(&updated.history, model).is_ok());
        let mut stop = action("compose_down", after);
        stop["file"] = json!("prod/pack-small-models.yaml");
        live.push(stop);
        let updated = previous.advance(&live, after).unwrap();
        let error = list.check(&updated.history, model).unwrap_err();
        assert!(
            error.is::<super::super::deployment::MissingDeployment>(),
            "{error:#}"
        );
    }
}
