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
use super::evidence::{BootEvidence, QuoteFields};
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
    fn valid_indices(&self) -> bool {
        self.visible
            .last()
            .is_some_and(|index| *index < self.history.len())
            && self.visible.windows(2).all(|pair| pair[0] < pair[1])
    }

    pub fn retain_witnesses(&mut self, witnesses: &BTreeSet<usize>) {
        self.retain_visible_and(|index, _| witnesses.contains(&index));
    }

    fn retain_visible_and(&mut self, keep: impl Fn(usize, &Value) -> bool) {
        let visible = std::mem::take(&mut self.visible);
        let history = std::mem::take(&mut self.history);
        for (index, action) in history.into_iter().enumerate() {
            if visible.binary_search(&index).is_ok() {
                self.visible.push(self.history.len());
            } else if !keep(index, &action) {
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
    boot_digest(model, &model.rt_mr[3], manager, &manager.rt_mr[3])
}

pub(super) fn boot_digest(
    model: &QuoteFields,
    model_rtmr3: &[u8; 48],
    manager: &QuoteFields,
    manager_rtmr3: &[u8; 48],
) -> String {
    let mut digest = Sha256::new();
    for (quote, rtmr3) in [(model, model_rtmr3), (manager, manager_rtmr3)] {
        digest.update(quote.mr_config_id);
        digest.update(quote.mr_td);
        for register in &quote.rt_mr[..3] {
            digest.update(register);
        }
        digest.update(rtmr3);
    }
    hex::encode(digest.finalize())
}

#[derive(Clone, Copy)]
pub(super) struct ViewIdentity<'a> {
    pub model: &'a str,
    pub instance: &'a str,
    pub key: &'a str,
}

pub(super) struct MatchedView<'a> {
    view: &'a View,
    live_boot: String,
}

impl MatchedView<'_> {
    pub fn advance(&self, current: &[Value], now: Duration) -> Result<View> {
        let mut view = self.view.advance(current, now)?;
        self.live_boot.clone_into(&mut view.boot);
        Ok(view)
    }
}

/// Reuse a signed view across trailing replica-key events in either verified quote.
pub(super) fn matching_view<'a>(
    views: &'a [View],
    identity: &ViewIdentity<'_>,
    evidence: &BootEvidence,
) -> Option<MatchedView<'a>> {
    // Validated checkpoints contain one view per (model, instance) at most.
    let view = views.iter().find(|view| {
        view.model == identity.model
            && view.instance == identity.instance
            && view.key == identity.key
    })?;
    let live_boot = evidence.boot();
    evidence
        .boots()
        .any(|boot| boot.as_str() == view.boot)
        .then_some(MatchedView { view, live_boot })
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
            for name in [
                "timestamp",
                "action",
                "file",
                "file_sha256",
                "services",
                "image",
            ] {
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

fn timestamp(action: &Value) -> Result<Duration> {
    let date = action["timestamp"]
        .as_str()
        .context("missing action timestamp")?;
    let time = DateTime::parse_from_rfc3339(date)?;
    Ok(Duration::new(
        time.timestamp().try_into()?,
        time.timestamp_subsec_nanos(),
    ))
}

impl View {
    /// The same boot preserves recent entries in order, including across
    /// manager restarts. Only a continuing lifetime inherits older witnesses.
    pub fn advance(&self, current: &[Value], now: Duration) -> Result<Self> {
        let observed = now.as_secs();
        ensure!(
            observed >= self.observed && observed - self.observed < WINDOW / 2,
            "checkpoint observation gap"
        );
        let (start_index, start) =
            super::deployment::lifetime_start(current).context("no deployment manager start")?;
        let overlap = self.overlap(current, now)?;
        let restarted = start_index >= overlap.len();
        ensure!(
            restarted
                || super::deployment::lifetime_start(&self.history)
                    .is_some_and(|(_, previous)| action_id(previous) == action_id(start)),
            "compose-manager start regressed"
        );
        let visible = overlap.iter().map(|(index, _)| *index).collect();
        let mut next = Self {
            observed,
            visible,
            ..self.clone()
        };
        for &(previous, live) in &overlap {
            // Refresh fields added to the projection in newer verifier builds.
            // The action digest binds the complete quoted event, including fields
            // the older projection did not publish.
            next.history[previous] = current[live].clone();
        }
        let position = next.visible.len();
        let mut seen: HashSet<_> = self.history.iter().map(action_id).collect();
        for action in &current[position..] {
            let t = timestamp(action)?;
            ensure!(
                t.as_secs() >= self.observed.saturating_sub(60)
                    && t.as_secs() <= observed.saturating_add(60),
                "new action outside observation interval"
            );
            ensure!(seen.insert(action_id(action)), "replayed action");
            ensure!(
                next.history
                    .last()
                    .is_none_or(|last| timestamp(last).is_ok_and(|old| old <= t)),
                "action order regressed"
            );
            next.visible.push(next.history.len());
            next.history.push(action.clone());
        }
        // Overlap already proved that missing starts aged out. An older
        // checkpoint may not have projected their images. Keep rotated file
        // actions for the current policy check even across a restart. Only
        // actions after the latest start can become deployment witnesses.
        if overlap.len() < self.visible.len() {
            next.retain_visible_and(|index, action| {
                action["action"] != "compose_manager_started"
                    || self.visible.binary_search(&index).is_err()
            });
        }
        Ok(next)
    }

    fn overlap(&self, current: &[Value], now: Duration) -> Result<Vec<(usize, usize)>> {
        let cutoff = now.saturating_sub(Duration::from_secs(WINDOW));
        let mut visible = Vec::new();
        let mut position = 0;
        for &index in &self.visible {
            let previous = self
                .history
                .get(index)
                .context("invalid checkpoint action index")?;
            if current
                .get(position)
                .is_some_and(|live| action_id(previous) == action_id(live))
            {
                visible.push((index, position));
                position += 1;
            } else {
                ensure!(
                    timestamp(previous)? < cutoff,
                    "recent compose-manager action disappeared or moved"
                );
            }
        }
        Ok(visible)
    }
}

/// A projection digest binds fields that an older projection did not expose.
fn action_id(action: &Value) -> &Value {
    action
        .get("digest")
        .filter(|id| id.is_string())
        .unwrap_or(action)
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

    /// Registry origin used for related NEAR attestation endpoints.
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

    const IMAGE: &str = "nearaidev/compose-manager@sha256:ae4332fdb0bfccf6410bc153a58d0b72a596a989cbb98fd5b6461fe32e079814";

    fn signed_doc(key: &SigningKey, doc: &Document) -> Vec<u8> {
        let payload = serde_json::to_string(doc).unwrap();
        let signature = hex::encode(key.sign(payload.as_bytes()).to_bytes());
        serde_json::to_vec(&serde_json::json!({"payload": payload, "signature": signature}))
            .unwrap()
    }

    #[test]
    fn the_captured_glm_view_supplies_history_across_both_key_events() {
        use crate::near_verify::{
            evidence::tests::glm_replica, survey::Survey, target_for_model, NearVerifier,
        };

        let (replica, verified) = glm_replica();
        let target = target_for_model(&replica.model_name).unwrap();
        let actions = &replica.compose_manager_attestation.actions;
        let evidence = &verified.boot_evidence;
        let live_boot = evidence.boot();
        let doc: Document = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/near/glm-checkpoint-19aea169.json"
        ))
        .unwrap();
        let now = Duration::from_secs(doc.views[0].observed + 6 * 3600);
        let key = SigningKey::from_bytes(&[41; 32]);
        let approve = |doc: &Document| {
            let (doc, deployments) = verify(
                &signed_doc(&key, doc),
                &key.verifying_key(),
                now.as_secs(),
                PolicyUse::Current,
            )
            .unwrap();
            Approval {
                doc,
                deployments: deployments.unwrap(),
            }
        };
        let history = |approval: &Approval| {
            NearVerifier::checkpoint_actions(approval, target, &verified, actions, now).unwrap()
        };

        // The captured pair records the key event in both logs.
        assert_eq!(
            evidence.model.quote.rt_mr[3],
            evidence.manager.quote.rt_mr[3]
        );
        let model_prefix = evidence.model.candidates().nth(1).unwrap();
        let manager_prefix = evidence.manager.candidates().nth(1).unwrap();
        assert_eq!(
            doc.views[0].boot,
            boot_digest(
                &evidence.model.quote,
                model_prefix,
                &evidence.manager.quote,
                manager_prefix,
            )
        );
        let captured = approve(&doc);
        let history = history(&captured);
        assert!(history.starts_with(&captured.doc.views[0].history));
        assert_ne!(history, project(actions).unwrap());
        captured
            .deployments
            .check_live(&history, target.model)
            .unwrap();
        let error = captured
            .deployments
            .check_live(actions, target.model)
            .unwrap_err();
        assert!(
            format!("{error:#}").contains(
                "compose_down for key holder proxy-glm53 has no earlier touching compose_up"
            ),
            "{error:#}"
        );

        let survey = Survey::new(
            captured.deployments.clone(),
            captured.doc.views.clone(),
            None,
        );
        let policy = NearVerifier::verify_survey(&survey, target, &verified, actions, now).unwrap();
        let renewed = policy.observed.unwrap();
        assert_eq!(renewed.boot, live_boot);
        survey
            .deployments
            .check_live(&renewed.history, target.model)
            .unwrap();
    }

    #[test]
    fn projection_preserves_the_compose_manager_image_digest() {
        let actions = project(&[json!({
            "action": "compose_manager_started",
            "image": IMAGE,
            "timestamp": "2026-12-24T12:00:00Z"
        })])
        .unwrap();
        assert_eq!(actions[0]["image"], IMAGE);
        assert!(actions[0]["digest"].is_string());
    }

    #[test]
    fn reconciliation_upgrades_a_legacy_manager_start_projection() {
        let start = project(&[json!({
            "action": "compose_manager_started",
            "image": IMAGE,
            "timestamp": "1970-01-01T00:00:01Z"
        })])
        .unwrap()
        .remove(0);
        let mut legacy_start = start.clone();
        legacy_start.as_object_mut().unwrap().remove("image");
        let deploy = action("compose_up", 2);
        let previous = view(vec![legacy_start, deploy.clone()], 100);
        let added = action("docker_clean", 110);

        let advanced = previous
            .advance(
                &[start.clone(), deploy, added.clone()],
                Duration::from_secs(120),
            )
            .unwrap();

        assert_eq!(advanced.history[0]["image"], IMAGE);
        assert_eq!(advanced.history[2], added);
    }

    #[test]
    fn reconciliation_checks_the_whole_appended_sequence_for_repeats() {
        let start = action("compose_manager_started", 1);
        let prior = view(vec![start.clone()], 100);
        let clean = action("docker_clean", 101);
        let mut live = vec![start, clean.clone(), action("docker_evict", 101)];
        prior.advance(&live, Duration::from_secs(102)).unwrap();
        live.push(clean);
        let error = prior.advance(&live, Duration::from_secs(102)).unwrap_err();
        assert!(error.to_string().contains("replayed action"));
    }

    #[test]
    fn reconciliation_orders_appended_actions_within_a_second() {
        let start = action("compose_manager_started", 1);
        let prior = view(vec![start.clone()], 100);
        let mut up = action("compose_up", 101);
        up["timestamp"] = json!("1970-01-01T00:01:41.800Z");
        let mut down = action("compose_down", 101);
        down["timestamp"] = json!("1970-01-01T00:01:41.900Z");
        prior
            .advance(
                &[start.clone(), up.clone(), down.clone()],
                Duration::from_secs(102),
            )
            .unwrap();
        assert!(prior
            .advance(&[start, down, up], Duration::from_secs(102))
            .is_err());
    }

    #[test]
    fn a_fresh_manager_can_replace_a_fully_rotated_log_without_inheriting_witnesses() {
        let now = 2 * WINDOW;
        let mut prior = view(
            vec![
                action("compose_manager_started", 1),
                action("compose_up", 2),
            ],
            now - 20,
        );
        prior.visible = vec![0];
        let live = [
            action("compose_manager_started", now - 10),
            action("compose_up", now),
        ];
        let mut next = prior.advance(&live, Duration::from_secs(now)).unwrap();
        // The prior up is checked before pruning, but cannot be a witness.
        assert_eq!(next.history[0], prior.history[1]);
        assert_eq!(next.visible, [1, 2]);
        next.retain_witnesses(&BTreeSet::from([2]));
        assert_eq!(next.history, live);
        assert_eq!(next.visible, [0, 1]);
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
            .advance(
                &[start.clone(), recent.clone(), stop.clone()],
                Duration::from_secs(now),
            )
            .unwrap();
        assert_eq!(next.visible, [0, 2, 3]);
        assert_eq!(
            next.history,
            [start.clone(), deploy, recent.clone(), stop.clone()]
        );
        assert!(next
            .advance(
                &[start.clone(), recent.clone()],
                Duration::from_secs(now + 120)
            )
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
            assert!(
                old.advance(&actions, Duration::from_secs(at)).is_err(),
                "{actions:?} at {at}"
            );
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
        let mut allowlist: Value = serde_json::from_str(ALLOWLIST).unwrap();
        allowlist["revision"] =
            (super::super::deployment::compiled().unwrap().revision() + 1).into();
        allowlist["compose_manager_images"] = json!([IMAGE]);
        let allowlist = allowlist.to_string();
        let doc = Document {
            format: SCOPED_FORMAT.into(),
            model: Some(TARGETS[0].model.into()),
            policy: hex::encode(Sha256::digest(&allowlist)),
            allowlist: Some(allowlist),
            issued,
            expires: issued + TTL,
            views: vec![View {
                model: TARGETS[0].model.into(),
                ..view(vec![action("compose_up", issued)], issued)
            }],
        };
        signed_doc(key, &doc)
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
        let bytes = signed_doc(&key, &doc);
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

    fn qwen_actions() -> Vec<Value> {
        let report: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/near/qwen3.8-27b-report.json"
        ))
        .unwrap();
        let raw = report["model_attestations"][0]["compose_manager_attestation"]["actions"]
            .as_array()
            .unwrap();
        project(raw).unwrap()
    }

    #[test]
    fn rotation_requires_the_full_seven_days_including_fractional_seconds() {
        let actions = qwen_actions();
        let mut live = actions.clone();
        let stage = live.remove(3);
        assert_eq!(stage["action"], "compose_stage");
        let boundary = timestamp(&stage).unwrap() + Duration::from_secs(WINDOW);
        let previous = view(actions, boundary.as_secs() - 6 * 3600);

        // The manager retains an action exactly at the cutoff, then drops it.
        let before = boundary.checked_sub(Duration::from_nanos(1)).unwrap();
        assert!(previous.advance(&live, before).is_err());
        assert!(previous.advance(&live, boundary).is_err());
        let next = previous
            .advance(&live, boundary + Duration::from_nanos(1))
            .unwrap();
        assert!(!next.visible.contains(&3));
    }

    #[test]
    fn production_retention_fixture_keeps_a_later_retirement() {
        let actions = qwen_actions();
        assert!(actions
            .iter()
            .all(|action| { action.get("tag").is_none() && action.get("digest").is_some() }));
        let manager_starts = actions
            .iter()
            .filter(|action| action["action"] == "compose_manager_started")
            .collect::<Vec<_>>();
        assert_ne!(manager_starts.len(), 0);
        assert!(manager_starts
            .iter()
            .all(|action| action["image"].is_string()));
        let before = 1_796_910_827;
        let after = before + 86400;
        let previous = view(actions.clone(), before);
        let mut live = actions
            .iter()
            .filter(|a| {
                timestamp(a).unwrap().as_secs() + WINDOW >= after
                    || a["action"] == "compose_manager_started"
            })
            .cloned()
            .collect::<Vec<_>>();
        let list = super::super::deployment::compiled().unwrap();
        let model = super::super::TARGETS[0].model;
        assert!(list
            .check(&live, model)
            .unwrap_err()
            .is::<super::super::deployment::MissingDeployment>());
        let updated = previous.advance(&live, Duration::from_secs(after)).unwrap();
        assert!(list.check(&updated.history, model).is_ok());
        let mut stop = action("compose_down", after);
        stop["file"] = json!("prod/pack-small-models.yaml");
        live.push(stop);
        let updated = previous.advance(&live, Duration::from_secs(after)).unwrap();
        let error = list.check(&updated.history, model).unwrap_err();
        assert!(
            error.is::<super::super::deployment::MissingDeployment>(),
            "{error:#}"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one matrix test covers both checkpoint formats and renewal intervals"
    )]
    fn legacy_and_scoped_checkpoints_renew_every_six_or_twelve_hours_through_rotation() {
        const MODEL: &str = "z-ai/glm-5.3-flash";
        const OLD_IMAGE: &str = "nearaidev/compose-manager@sha256:a0c073085684e12e19f31bb279fc8da663a374199bfecc47b04167ae79eaa766";
        const PATH: &str = "prod/glm-5.3-flash-vllm-pd2x2.yaml";
        const OLD_SHA: &str = "1c92e074af96b33f7dd7d12482c79700fd022d515f80860c1d6612c93e6b6e3d";
        const NEW_SHA: &str = "0baa338087f3b6b0c17fc015c756cdd6f38b66b721f67ca916121a52efb3a23c";
        const CURRENT: &str = include_str!("../../tests/fixtures/near/glm-holders-policy.json");

        let key = SigningKey::from_bytes(&[73; 32]);
        let signed_policy =
            super::super::deployment::Allowlist::reviewed(CURRENT, PolicyUse::Current).unwrap();
        let current_policy = hex::encode(Sha256::digest(CURRENT));
        let at_text = |at: u64| {
            DateTime::from_timestamp(i64::try_from(at).unwrap(), 0)
                .unwrap()
                .to_rfc3339()
        };
        let projected = |raw: Value| project(&[raw]).unwrap().remove(0);
        let start = |at: u64, image: &str| {
            projected(serde_json::json!({
                "action": "compose_manager_started",
                "image": image,
                "timestamp": at_text(at)
            }))
        };
        let up = |at: u64, sha: &str, services: &[&str]| {
            projected(serde_json::json!({
                "action": "compose_up",
                "file": PATH,
                "file_sha256": sha,
                "services": services,
                "timestamp": at_text(at)
            }))
        };
        let clean = |at: u64| {
            projected(serde_json::json!({
                "action": "docker_clean",
                "timestamp": at_text(at)
            }))
        };

        for cadence in [6 * 3600, 12 * 3600] {
            for legacy in [true, false] {
                let observed = 1_798_000_000;
                let mut all = vec![
                    start(observed - 100, OLD_IMAGE),
                    up(observed - 90, OLD_SHA, &["proxy-glm53"]),
                ];
                let mut history = all.clone();
                if legacy {
                    // v1 projections did not publish the image, but their digest
                    // still binds the full action and lets the next report restore it.
                    history[0].as_object_mut().unwrap().remove("image");
                }
                let initial = View {
                    model: MODEL.into(),
                    observed,
                    visible: (0..history.len()).collect(),
                    history: history.clone(),
                    ..view(Vec::new(), observed)
                };
                let doc = if legacy {
                    Document {
                        format: FORMAT.into(),
                        model: None,
                        allowlist: None,
                        policy: policy(),
                        issued: observed,
                        expires: observed + TTL,
                        views: vec![initial],
                    }
                } else {
                    Document {
                        format: SCOPED_FORMAT.into(),
                        model: Some(MODEL.into()),
                        allowlist: Some(CURRENT.into()),
                        policy: current_policy.clone(),
                        issued: observed,
                        expires: observed + TTL,
                        views: vec![initial],
                    }
                };
                let purpose = if legacy {
                    PolicyUse::Predecessor
                } else {
                    PolicyUse::Current
                };
                let (decoded, _) = verify(
                    &signed_doc(&key, &doc),
                    &key.verifying_key(),
                    observed,
                    purpose,
                )
                .unwrap();
                let mut view = decoded.views.into_iter().next().unwrap();

                let end = observed + 15 * 86400;
                let mut now = observed + cadence;
                while now <= end {
                    if now == observed + 6 * 86400 || now == observed + 12 * 86400 {
                        all.push(start(now - 20, IMAGE));
                        all.push(up(now - 10, NEW_SHA, &["proxy-glm53-a", "proxy-glm53-b"]));
                    }
                    all.push(clean(now));
                    let live = all
                        .iter()
                        .filter(|action| timestamp(action).unwrap().as_secs() + WINDOW >= now)
                        .cloned()
                        .collect::<Vec<_>>();
                    let mut next = view.advance(&live, Duration::from_secs(now)).unwrap();
                    let (_, witnesses) = signed_policy
                        .check_lifetime_and_witnesses(&next.history, MODEL)
                        .unwrap();
                    next.retain_witnesses(&witnesses);

                    let renewed = Document {
                        format: SCOPED_FORMAT.into(),
                        model: Some(MODEL.into()),
                        allowlist: Some(CURRENT.into()),
                        policy: current_policy.clone(),
                        issued: now,
                        expires: now + TTL,
                        views: vec![next],
                    };
                    let (doc, _) = verify(
                        &signed_doc(&key, &renewed),
                        &key.verifying_key(),
                        now,
                        PolicyUse::Current,
                    )
                    .unwrap();
                    view = doc.views.into_iter().next().unwrap();
                    now += cadence;
                }
            }
        }
    }
}
