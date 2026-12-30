//! Registry leases for compose versions the signed allow-list does not carry yet.
//!
//! A lease only adds a version to a private copy of the allow-list for one
//! report, and every check then runs unchanged on that copy. A refused, failed
//! or unreadable lookup leaves the version unreviewed, as before.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, FixedOffset, Utc};
use serde::de::{DeserializeSeed, Error as _, IgnoredAny, MapAccess, Visitor};
use serde_json::Value;
use tokio::time::Instant;
use tracing::{info, warn};

use super::checkpoint::Approval;
use super::deployment::LeasedVersion;
use super::{blocking, evidence, Authenticated};

const PROVIDER: &str = "near";
const KIND: &str = "near.compose.v1";
const WIRE_VERSION: u64 = 1;
const LIFETIME: Duration = Duration::from_secs(600);
/// How long after its first staging or start a compose version may run on leases.
const MAX_LEASED: u64 = 7 * 86400;
const MAX_LOOKUPS: usize = 16;
const RESPONSE_LIMIT: usize = 64 * 1024;
const RETRY_DELAY: Duration = Duration::from_millis(500);

/// A compose file path and its sha256.
type Identity = (String, String);
type Candidates = BTreeMap<Identity, Option<DateTime<FixedOffset>>>;
type Replicas = Vec<(String, Result<Authenticated>)>;

pub(super) struct Client {
    http: reqwest::Client,
    url: reqwest::Url,
}

struct Grant {
    leased: LeasedVersion,
    expires_at: u64,
}

impl Client {
    /// A client for the lease endpoint on the checkpoint registry's origin.
    pub fn new(registry: &reqwest::Url) -> Result<Self> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Self {
            http,
            url: registry.join("/attestations/tee/lease")?,
        })
    }

    pub async fn extend(
        &self,
        model: &'static str,
        pinned: &'static str,
        approval: &mut Arc<Approval>,
        replicas: Replicas,
    ) -> Result<(Replicas, Option<Instant>)> {
        let signed = Arc::clone(approval);
        let (replicas, unknown) = blocking(move || {
            // A missing log can change both the report-wide count and the earliest date.
            if replicas
                .iter()
                .any(|(key, result)| result.is_err() && evidence::presents_pinned(key, pinned))
            {
                return Ok((replicas, Candidates::new()));
            }
            let logs = replicas.iter().filter_map(|(_, result)| {
                let authenticated = result.as_ref().ok()?;
                Some(
                    authenticated
                        .replica
                        .compose_manager_attestation
                        .actions
                        .as_slice(),
                )
            });
            let unknown = unreviewed(&signed, model, logs);
            Ok((replicas, unknown))
        })
        .await?;
        let (merged, until) = self
            .resolve(model, Arc::clone(approval), unknown, Utc::now)
            .await;
        *approval = merged;
        Ok((replicas, until))
    }

    async fn resolve(
        &self,
        model: &str,
        approval: Arc<Approval>,
        unknown: Candidates,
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
        let started = Instant::now();
        let wall = clock();
        let Ok(now) = u64::try_from(wall.timestamp()) else {
            return (approval, None);
        };
        let lookups = unknown.into_iter().filter_map(|((path, sha), first)| {
            let first = first?;
            if first > wall {
                return None;
            }
            // Keep the start precise and round the key deadline down to a Unix second.
            let cap = u64::try_from(first.timestamp())
                .ok()?
                .checked_add(MAX_LEASED)?;
            if cap <= now || !valid_identity(&path, &sha) {
                return None;
            }
            Some(async move {
                let version = format!("{path}@{sha}");
                let grant = self.lookup(&version, cap, clock).await;
                (path, sha, version, cap, grant)
            })
        });
        let replies = futures_util::future::join_all(lookups).await;
        let Ok(finished) = u64::try_from(clock().timestamp()) else {
            return (approval, None);
        };
        let finished = finished.max(now);
        let mut expires_at = approval
            .doc
            .expires
            .min(now.saturating_add(LIFETIME.as_secs()));
        let mut grants = Vec::new();
        for (path, sha, version, cap, grant) in replies {
            match grant {
                Ok(Some(grant)) if grant.expires_at.min(cap) > finished => {
                    expires_at = expires_at.min(grant.expires_at).min(cap);
                    info!(
                        model,
                        version,
                        expires_at = grant.expires_at,
                        "NEAR registry granted a compose version lease"
                    );
                    grants.push((path, sha, grant.leased));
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
        // Anchor short leases and checkpoint expiry before any network wait, too.
        let remaining = Duration::from_secs(expires_at - now).saturating_sub(Duration::from_nanos(
            u64::from(wall.timestamp_subsec_nanos()),
        ));
        let until = started + remaining;
        let signed = Arc::clone(&approval);
        let merged = blocking(move || {
            let mut doc = signed.doc.clone();
            doc.expires = expires_at;
            Ok(Approval {
                doc,
                deployments: signed.deployments.with_leases(grants)?,
            })
        })
        .await;
        match merged {
            Ok(merged) if Instant::now() < until => (Arc::new(merged), Some(until)),
            Ok(_) => (approval, None),
            Err(error) => {
                warn!(model, error = %format!("{error:#}"), "NEAR compose leases did not apply");
                (approval, None)
            }
        }
    }

    async fn lookup(
        &self,
        value: &str,
        cap: u64,
        clock: fn() -> DateTime<Utc>,
    ) -> Result<Option<Grant>> {
        // A version can age out while other lookups in the batch are starting.
        let in_window = |at: DateTime<Utc>| u64::try_from(at.timestamp()).is_ok_and(|t| t < cap);
        let request = || async {
            if in_window(clock()) {
                self.request(value).await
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
        let Some(body) = body else { return Ok(None) };
        let now = clock();
        if !in_window(now) {
            return Ok(None);
        }
        let value = value.to_owned();
        blocking(move || grant(&body, &value, now)).await.map(Some)
    }

    async fn request(&self, value: &str) -> Result<Option<Vec<u8>>> {
        let response = self
            .http
            .get(self.url.clone())
            .query(&[("provider", PROVIDER), ("kind", KIND), ("value", value)])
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
}

fn valid_identity(path: &str, sha: &str) -> bool {
    path.len() <= 256
        && path
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
        && sha.len() == 64
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn version(action: &Value) -> Option<(&str, &str)> {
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

fn action_time(action: &Value) -> Option<DateTime<FixedOffset>> {
    lease_time(action["timestamp"].as_str()?).ok()
}

fn unreviewed<'a>(
    approval: &Approval,
    model: &str,
    logs: impl Iterator<Item = &'a [Value]>,
) -> Candidates {
    let mut earliest = Candidates::new();
    for actions in logs {
        for action in actions {
            let Some((path, sha)) = version(action) else {
                continue;
            };
            if approval.deployments.reviews(path, sha) {
                continue;
            }
            let at = action_time(action);
            // None sorts first, so an undated occurrence stays disqualifying.
            earliest
                .entry((path.to_owned(), sha.to_owned()))
                .and_modify(|first| *first = (*first).min(at))
                .or_insert(at);
            if earliest.len() > MAX_LOOKUPS {
                return earliest;
            }
        }
    }
    if earliest.is_empty() {
        return earliest;
    }
    // The window belongs to the version across replica and manager changes.
    // Other views can date a candidate but cannot introduce one.
    for view in &approval.doc.views {
        if view.model != model {
            continue;
        }
        for action in &view.history {
            let Some((path, sha)) = version(action) else {
                continue;
            };
            if let Some(first) = earliest.get_mut(&(path.to_owned(), sha.to_owned())) {
                *first = (*first).min(action_time(action));
            }
        }
    }
    earliest
}

// Extensions can contain valid JSON numbers outside the range of serde_json::Value.
#[derive(Clone, Copy)]
enum WireObject {
    Answer,
    Scope,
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
                (Self::Answer, "scope") => map.next_value_seed(Self::Scope)?,
                (Self::Answer, "version" | "provider" | "kind" | "value" | "expires_at")
                | (Self::Scope, "kind" | "services" | "containers" | "serving") => {
                    map.next_value::<crate::strict_json::UniqueValue>()?.0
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

fn grant(body: &[u8], value: &str, now: DateTime<Utc>) -> Result<Grant> {
    let mut decoder = serde_json::Deserializer::from_str(std::str::from_utf8(body)?);
    let mut answer = WireObject::Answer
        .deserialize(&mut decoder)
        .context("decode lease response")?;
    decoder.end()?;
    ensure!(
        answer["version"].as_u64() == Some(WIRE_VERSION),
        "missing or unsupported lease wire version"
    );
    ensure!(
        answer["provider"] == PROVIDER && answer["kind"] == KIND && answer["value"] == value,
        "lease names another identity"
    );
    let raw = answer["expires_at"]
        .as_str()
        .context("invalid lease expiry")?;
    let end = lease_time(raw).context("lease expiry")?;
    let limit = now + Duration::from_secs(MAX_LEASED);
    // Chrono truncates fractional digits beyond nanoseconds, even at the limit.
    let subnanosecond = raw.split_once('.').is_some_and(|(_, fraction)| {
        fraction
            .bytes()
            .take_while(u8::is_ascii_digit)
            .skip(9)
            .any(|b| b != b'0')
    });
    ensure!(
        end < limit || (end == limit && !subnanosecond),
        "lease runs past the 7-day maximum"
    );
    ensure!(end.timestamp() > now.timestamp(), "lease has expired");
    let expires_at = end.timestamp().try_into()?;
    let scope = answer["scope"].take();
    ensure!(scope["kind"].is_string(), "invalid lease scope kind");
    Ok(Grant {
        leased: LeasedVersion::parse(scope)?,
        expires_at,
    })
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test fixtures fail the test")]
pub(super) mod tests {
    use super::*;
    use crate::near_verify::checkpoint::{self, Document, SCOPED_FORMAT};
    use crate::near_verify::deployment::Allowlist;
    use axum::extract::{Query, RawQuery};
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::Router;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    const MODEL: &str = "Qwen/Qwen3.8-27B";
    const NOW: u64 = 1_800_000_000;
    const SHA: &str = "aa00000000000000000000000000000000000000000000000000000000000000";
    const PATH: &str = "prod/new.yaml";

    fn value() -> String {
        format!("{PATH}@{SHA}")
    }

    fn scope() -> Value {
        json!({
            "kind": "serving",
            "services": ["proxy-qwen38-27b"],
            "serving": {MODEL: ["proxy-qwen38-27b"]},
            "later": true,
        })
    }

    fn answer(expires_at: u64) -> Value {
        lease_answer(&value(), &scope(), expires_at)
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
        let app = Router::new().route("/attestations/tee/lease", get(lease));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            reqwest::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Client::new(&url).unwrap()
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
                    "services": ["proxy-qwen38-27b"],
                    "serving": {MODEL: ["proxy-qwen38-27b"]},
                }}},
                "targets": {MODEL: {"key_holders": ["proxy-qwen38-27b"]}},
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
        let logs = replicas.iter().map(Vec::as_slice);
        let unknown = unreviewed(&signed, MODEL, logs);
        client.resolve(MODEL, signed, unknown, now).await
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
        assert!(ok(answer(NOW + MAX_LEASED)).is_ok());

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
        let at_limit = |suffix: &str| {
            let mut body = answer(NOW + MAX_LEASED);
            body["expires_at"] = json!(body["expires_at"]
                .as_str()
                .unwrap()
                .replace(".000000Z", suffix));
            body
        };
        assert!(ok(at_limit(".0000000000+00:00")).is_ok());
        for suffix in [".000001Z", ".0000000001Z", "\u{2212}00:00"] {
            broken.push(at_limit(suffix));
        }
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
        broken.push(answer(NOW + MAX_LEASED + 1));
        for body in broken {
            assert!(ok(body.clone()).is_err(), "{body}");
        }
        assert!(grant(b"[]", &value(), now()).is_err());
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
            let grant = client.lookup(&value(), cap, clock).await.unwrap();
            assert!(grant.is_none());
            assert_eq!(CALLS.load(Ordering::SeqCst), expected_calls);
        }
    }

    #[tokio::test]
    async fn an_expired_answer_is_ignored_even_if_it_was_current_at_lookup_start() {
        static READS: AtomicUsize = AtomicUsize::new(0);
        let client = serve(replying(vec![(StatusCode::OK, answer(NOW + 1))])).await;
        let signed = approval();
        let unknown = Candidates::from([((PATH.into(), SHA.into()), Some(now().fixed_offset()))]);
        let (policy, until) = client
            .resolve(MODEL, Arc::clone(&signed), unknown, || {
                if READS.fetch_add(1, Ordering::SeqCst) == 0 {
                    now()
                } else {
                    now() + Duration::from_secs(1)
                }
            })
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
    async fn a_refused_unreadable_or_out_of_scope_lease_leaves_the_signed_policy() {
        let mut extra_target = answer(NOW + 600);
        extra_target["scope"]["serving"]["example/other"] = json!(["proxy-qwen38-27b"]);
        for reply in [
            (
                StatusCode::NOT_FOUND,
                json!({"detail": "Identity is not leasable"}),
            ),
            (StatusCode::OK, json!({"version": 2})),
            (StatusCode::OK, json!("x".repeat(RESPONSE_LIMIT))),
            (StatusCode::OK, extra_target),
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
    async fn a_lease_window_starts_at_the_first_quoted_deployment() {
        let registry = replying(vec![(StatusCode::OK, answer(NOW + 600))]);
        let client = serve(Arc::clone(&registry)).await;
        let mut future = up(PATH, SHA, NOW);
        future["timestamp"] = json!((now() + Duration::from_nanos(1)).to_rfc3339());
        let signed = approval();
        let (policy, until) = extend(&client, Arc::clone(&signed), &[vec![future.clone()]]).await;
        assert!(Arc::ptr_eq(&policy, &signed) && until.is_none());
        assert_eq!(registry.calls.load(Ordering::SeqCst), 0);

        let replicas = [vec![future], vec![up(PATH, SHA, NOW)]];
        let (policy, _) = extend(&client, signed, &replicas).await;
        assert!(policy.deployments.reviews(PATH, SHA));
        assert_eq!(registry.calls.load(Ordering::SeqCst), 1);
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
    async fn a_replica_change_keeps_the_first_deployment_date_for_the_same_version() {
        let registry = replying(vec![(StatusCode::OK, answer(NOW + 600))]);
        let client = serve(Arc::clone(&registry)).await;
        let mut signed = approval();
        Arc::get_mut(&mut signed)
            .unwrap()
            .doc
            .views
            .push(checkpoint::View {
                model: MODEL.into(),
                instance: "previous-replica".into(),
                key: String::new(),
                boot: String::new(),
                observed: NOW,
                visible: vec![0, 1, 2],
                history: vec![
                    up("prod/other.yaml", SHA, NOW - MAX_LEASED),
                    up(PATH, SHA, NOW - MAX_LEASED + 30),
                    up(PATH, &"b".repeat(64), NOW - 60),
                ],
            });
        let replicas = [vec![up(PATH, SHA, NOW)]];
        let (merged, _) = extend(&client, signed, &replicas).await;
        assert!(merged.deployments.reviews(PATH, SHA));
        assert_eq!(merged.doc.expires, NOW + 30);
        assert_eq!(registry.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn signed_history_versions_and_reviewed_versions_are_handled() {
        let registry = replying(vec![]);
        let client = serve(Arc::clone(&registry)).await;
        let replicas = [vec![up("prod/old.yaml", "bb", NOW - 60)]];
        let (_, deadline) = extend(&client, approval(), &replicas).await;
        assert!(deadline.is_none());
        assert_eq!(registry.calls.load(Ordering::SeqCst), 0);

        let mut signed = approval();
        Arc::get_mut(&mut signed)
            .unwrap()
            .doc
            .views
            .push(checkpoint::View {
                model: MODEL.into(),
                instance: "I-1".into(),
                key: String::new(),
                boot: String::new(),
                observed: NOW,
                visible: vec![],
                history: vec![up(PATH, SHA, NOW - MAX_LEASED - 1)],
            });
        let replicas = [vec![up(PATH, SHA, NOW - 60)]];
        let (_, deadline) = extend(&client, signed, &replicas).await;
        assert!(deadline.is_none(), "the signed history dates the version");
        assert_eq!(registry.calls.load(Ordering::SeqCst), 0);
    }
}
