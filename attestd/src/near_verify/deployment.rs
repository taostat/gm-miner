//! The reviewed compose version behind a replica's key-holding proxy.
//!
//! NEAR deploys the services after launcher boot. The manager's quoted log
//! ties those changes to reviewed compose files and the proxy serving the model.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::Value;

pub(super) const ALLOWLIST: &str = include_str!("../../references/near/compose-allowlist.json");
const SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PolicyUse {
    Current,
    /// A survey evaluates the signed history under its current reviewed policy.
    Predecessor,
}

/// Action kinds that neither run a compose version nor touch a container.
const INERT_ACTIONS: [&str; 7] = [
    "compose_manager_started",
    "dstack_agent_start",
    "dstack_agent_stop",
    "dstack_agent_restart",
    "kernel_algif_blacklist_ok",
    "kernel_algif_blacklist_script_failed",
    "kernel_algif_blacklist_invocation_failed",
];

/// path -> file sha256 -> what that reviewed version runs.
type Versions = BTreeMap<String, BTreeMap<String, Version>>;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Allowlist {
    schema_version: u32,
    network: String,
    revision: u64,
    compose_repo: String,
    versions: Versions,
    targets: BTreeMap<String, Target>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    /// Runs services in at least one model's serving chain.
    Serving,
    /// Shown inert from its content: no host sockets, privileges or devices.
    Utility,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Version {
    kind: Kind,
    services: BTreeSet<String>,
    #[serde(default)]
    containers: BTreeMap<String, String>,
    /// model -> the services a request for it passes through in this version.
    #[serde(default)]
    serving: BTreeMap<String, BTreeSet<String>>,
}

/// A version described by a registry lease.
pub(super) struct LeasedVersion(Version);

impl LeasedVersion {
    pub(super) fn parse(scope: Value) -> Result<Self> {
        let version: Version =
            serde_json::from_value(scope).context("decode leased compose scope")?;
        version.validate()?;
        Ok(Self(version))
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Target {
    key_holders: BTreeSet<String>,
}

static COMPILED: LazyLock<Result<Allowlist, String>> =
    LazyLock::new(|| Allowlist::parse(ALLOWLIST).map_err(|error| format!("{error:#}")));

/// The allow-list compiled into this build.
///
/// # Errors
///
/// Returns an error when the compiled file does not parse.
pub fn compiled() -> Result<&'static Allowlist> {
    COMPILED
        .as_ref()
        .map_err(|error| anyhow::anyhow!("NEAR compose allow-list: {error}"))
}

/// One quote-authenticated compose-manager action, as far as it matters here.
struct Action<'a> {
    kind: &'a str,
    file: Option<&'a str>,
    sha: Option<&'a str>,
    services: Option<BTreeSet<&'a str>>,
}

impl<'a> Action<'a> {
    fn parse(value: &'a Value) -> Result<Self> {
        let text = |name| value.get(name).and_then(Value::as_str);
        let kind = text("action").context("compose-manager action has no kind")?;
        let services = match value.get("services") {
            None | Some(Value::Null) => None,
            Some(Value::Array(names)) => Some(
                names
                    .iter()
                    .map(|name| name.as_str().context("service name is not a string"))
                    .collect::<Result<_>>()?,
            ),
            Some(_) => bail!("compose-manager {kind} services is not a list"),
        };
        Ok(Self {
            kind,
            file: text("file"),
            sha: text("file_sha256"),
            services,
        })
    }

    fn deploys(&self) -> bool {
        self.kind == "compose_up" || self.kind == "compose_down"
    }
}

pub(super) fn lifetime_start(actions: &[Value]) -> Option<(usize, &Value)> {
    actions
        .iter()
        .enumerate()
        .rev()
        .find(|(_, action)| action["action"] == "compose_manager_started")
}

fn parse_actions(actions: &[Value]) -> Result<Vec<Action<'_>>> {
    actions.iter().map(Action::parse).collect()
}

#[derive(Debug, thiserror::Error)]
#[error("no retained action deployed a {0} key holder")]
pub(super) struct MissingDeployment(String);

impl Allowlist {
    /// Parse and check an allow-list file.
    ///
    /// # Errors
    ///
    /// Returns an error for another schema version or an inconsistent file.
    pub fn parse(json: &str) -> Result<Self> {
        let list: Self = serde_json::from_str(json).context("decode NEAR compose allow-list")?;
        ensure!(
            list.schema_version == SCHEMA_VERSION,
            "NEAR compose allow-list schema {} is not {SCHEMA_VERSION}",
            list.schema_version
        );
        ensure!(
            list.network == "mainnet" || list.network == "testnet",
            "NEAR compose allow-list network {:?} is unknown",
            list.network
        );
        for (path, shas) in &list.versions {
            for (sha, version) in shas {
                version
                    .validate()
                    .with_context(|| format!("NEAR compose version {path}@{sha}"))?;
            }
        }
        for (model, target) in &list.targets {
            for holder in &target.key_holders {
                ensure!(
                    list.all_versions()
                        .any(|(_, _, version)| version.serves(model, holder)),
                    "{model} key holder {holder} serves it in no reviewed version"
                );
            }
        }
        Ok(list)
    }

    pub(super) fn reviewed(raw: &str, purpose: PolicyUse) -> Result<Self> {
        let candidate = Self::parse(raw)?;
        let base = compiled()?;
        let earlier = purpose == PolicyUse::Predecessor && candidate.revision < base.revision;
        ensure!(
            candidate.targets == base.targets
                && candidate.network == base.network
                && candidate.compose_repo == base.compose_repo
                && (candidate.revision > base.revision || raw == ALLOWLIST || earlier),
            "signed deployment policy changed the pinned targets, network, repository or revision"
        );
        Ok(candidate)
    }

    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    #[cfg(test)]
    pub fn check(&self, actions: &[Value], model: &str) -> Result<String> {
        let actions = parse_actions(actions)?;
        self.check_actions(&actions)?;
        self.check_parsed(&actions, model)
    }

    fn check_parsed(&self, actions: &[Action<'_>], model: &str) -> Result<String> {
        let target = self
            .targets
            .get(model)
            .with_context(|| format!("no reviewed NEAR deployment serves {model}"))?;
        let mut deployed = BTreeSet::new();
        for holder in &target.key_holders {
            let Some(latest) = actions
                .iter()
                .rev()
                .find(|action| self.touches(action, holder))
            else {
                continue;
            };
            let (path, sha, version) = self.deployed(latest, &format!("key holder {holder}"))?;
            ensure!(
                version.serves(model, holder),
                "{path}@{sha} does not serve {model} through key holder {holder}"
            );
            deployed.insert(format!("{path}@{sha}"));
        }
        if deployed.is_empty() {
            return Err(MissingDeployment(model.to_owned()).into());
        }
        Ok(deployed.into_iter().collect::<Vec<_>>().join(", "))
    }

    #[cfg(test)]
    pub(super) fn check_live(&self, actions: &[Value], model: &str) -> Result<String> {
        self.check_live_with_denylist(actions, model, &BTreeSet::new())
    }

    pub(super) fn check_live_with_denylist(
        &self,
        actions: &[Value],
        model: &str,
        denied: &BTreeSet<(String, String)>,
    ) -> Result<String> {
        let parsed = parse_actions(actions)?;
        self.check_actions(&parsed)?;
        let (start, _) = lifetime_start(actions).context("no deployment manager start")?;
        for (path, sha) in actions.iter().filter_map(super::lease::version) {
            ensure!(
                !denied.contains(&(super::lease::KIND.to_owned(), format!("{path}@{sha}"))),
                "NEAR compose version is on the provider denylist"
            );
        }
        self.check_parsed(&parsed[start..], model)
    }

    pub(super) fn check_lifetime_and_witnesses(
        &self,
        actions: &[Value],
        model: &str,
    ) -> Result<(String, BTreeSet<usize>)> {
        let parsed = parse_actions(actions)?;
        self.check_actions(&parsed)?;
        let (start, _) = lifetime_start(actions).context("no deployment manager start")?;
        let current = &parsed[start..];
        let deployed = self.check_parsed(current, model)?;
        let witnesses = self.holder_witnesses_parsed(current, model)?;
        Ok((
            deployed,
            witnesses.into_iter().map(|index| index + start).collect(),
        ))
    }

    fn check_actions(&self, actions: &[Action<'_>]) -> Result<()> {
        for action in actions {
            self.check_action(action)?;
        }
        Ok(())
    }

    fn holder_witnesses_parsed(
        &self,
        actions: &[Action<'_>],
        model: &str,
    ) -> Result<BTreeSet<usize>> {
        let target = self.targets.get(model).context("unknown NEAR model")?;
        Ok(target
            .key_holders
            .iter()
            .filter_map(|holder| {
                actions
                    .iter()
                    .rposition(|action| self.touches(action, holder))
            })
            .collect())
    }

    fn all_versions(&self) -> impl Iterator<Item = (&str, &str, &Version)> {
        self.versions.iter().flat_map(|(path, shas)| {
            shas.iter()
                .map(move |(sha, version)| (path.as_str(), sha.as_str(), version))
        })
    }

    fn version(&self, path: &str, sha: &str) -> Option<&Version> {
        self.versions.get(path)?.get(sha)
    }

    pub(super) fn reviews(&self, path: &str, sha: &str) -> bool {
        self.version(path, sha).is_some()
    }

    /// A private copy that also accepts the leased versions; reviewed ones are kept as signed.
    pub(super) fn with_leases(
        &self,
        leases: impl IntoIterator<Item = (String, String, LeasedVersion)>,
    ) -> Self {
        let mut merged = self.clone();
        for (path, sha, LeasedVersion(version)) in leases {
            merged
                .versions
                .entry(path)
                .or_default()
                .entry(sha)
                .or_insert(version);
        }
        merged
    }

    /// The reviewed version `action` brought up; a stop or unknown version fails.
    fn deployed<'s>(
        &'s self,
        action: &Action<'_>,
        what: &str,
    ) -> Result<(&'s str, &'s str, &'s Version)> {
        ensure!(
            action.kind == "compose_up",
            "{what} was last stopped by a {}",
            action.kind
        );
        let (Some(path), Some(sha)) = (action.file, action.sha) else {
            bail!("{what} was last deployed without a file version");
        };
        let (path, versions) = self
            .versions
            .get_key_value(path)
            .with_context(|| format!("{what} was last deployed by unreviewed {path}"))?;
        let (sha, version) = versions
            .get_key_value(sha)
            .with_context(|| format!("{what} was last deployed by unreviewed {path}@{sha}"))?;
        Ok((path, sha, version))
    }

    fn check_action(&self, action: &Action<'_>) -> Result<()> {
        match action.kind {
            "compose_up" | "compose_stage" => {
                let (Some(path), Some(sha)) = (action.file, action.sha) else {
                    bail!("compose-manager {} names no file version", action.kind);
                };
                let version = self
                    .version(path, sha)
                    .with_context(|| format!("{} of unreviewed {path}@{sha}", action.kind))?;
                if let Some(services) = &action.services {
                    ensure!(
                        services
                            .iter()
                            .all(|service| version.services.contains(*service)),
                        "{} of {path}@{sha} names a service it does not define",
                        action.kind
                    );
                }
                Ok(())
            }
            // A clean prunes only stopped containers and unused images and
            // volumes; an evict deletes one model's cache (its `container` is a
            // model id) and refuses while that model is served.
            "compose_down" | "docker_restart" | "docker_clean" | "docker_evict" => Ok(()),
            kind if INERT_ACTIONS.contains(&kind) => Ok(()),
            kind => bail!("compose-manager action {kind} is not understood"),
        }
    }

    /// Whether `action` may have started, stopped or replaced `service`.
    fn touches(&self, action: &Action<'_>, service: &str) -> bool {
        if !action.deploys() {
            return false;
        }
        if let Some(services) = &action.services {
            return services.contains(service);
        }
        let Some(path) = action.file else {
            return true;
        };
        if let (true, Some(version)) = (
            action.kind == "compose_up",
            action.sha.and_then(|sha| self.version(path, sha)),
        ) {
            return version.services.contains(service);
        }
        self.versions.get(path).is_none_or(|versions| {
            versions
                .values()
                .any(|version| version.services.contains(service))
        })
    }
}

impl Version {
    fn validate(&self) -> Result<()> {
        match self.kind {
            Kind::Utility => ensure!(self.serving.is_empty(), "a utility version serves a model"),
            Kind::Serving => {}
        }
        for chain in self.serving.values() {
            ensure!(
                chain.is_subset(&self.services),
                "its serving chain names a service it does not define"
            );
        }
        ensure!(
            self.containers
                .values()
                .all(|service| self.services.contains(service)),
            "a container maps to a service it does not define"
        );
        Ok(())
    }

    fn serves(&self, model: &str, service: &str) -> bool {
        self.serving
            .get(model)
            .is_some_and(|chain| chain.contains(service))
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test fixtures fail the test")]
mod tests {
    use super::*;
    use serde_json::json;

    const MODEL: &str = "Qwen/Qwen3.8-27B";
    const PACK: &str = "prod/pack.yaml";

    fn serving(services: &[&str], chain: &[&str]) -> Value {
        json!({"kind": "serving", "services": services, "serving": {MODEL: chain}})
    }

    fn file() -> Value {
        let all = ["engine", "engine-old", "proxy", "proxy-glm"];
        json!({
            "schema_version": 1,
            "network": "mainnet",
            "revision": 3,
            "compose_repo": "nearai/cvm-compose-files",
            "versions": {
                PACK: {
                    "a1": serving(&all, &["engine", "proxy"]),
                    "b2": serving(&all, &["engine", "proxy"]),
                    "c3": serving(&all, &["engine-old", "proxy"]),
                    "d4": {"kind": "serving", "services": all, "serving": {}},
                },
                "prod/util.yaml": {
                    "u1": {
                        "kind": "utility",
                        "services": ["certbot"],
                        "containers": {"certbot-1": "certbot"},
                    },
                },
            },
            "targets": {MODEL: {"key_holders": ["proxy"]}},
        })
    }

    fn list() -> Allowlist {
        Allowlist::parse(&file().to_string()).unwrap()
    }

    fn up(path: &str, sha: &str, services: Option<&[&str]>) -> Value {
        json!({"action": "compose_up", "file": path, "file_sha256": sha, "services": services})
    }

    fn down(path: &str, services: Option<&[&str]>) -> Value {
        json!({"action": "compose_down", "file": path, "services": services})
    }

    fn check(actions: &[Value]) -> Result<String> {
        list().check(actions, MODEL)
    }

    #[test]
    fn a_denied_utility_version_is_not_admitted_with_a_signed_serving_version() {
        let actions = vec![
            json!({"action":"compose_manager_started"}),
            up("prod/util.yaml", "u1", None),
            up(PACK, "a1", None),
        ];
        let denied =
            BTreeSet::from([("near.compose.v1".to_owned(), "prod/util.yaml@u1".to_owned())]);
        assert!(list()
            .check_live_with_denylist(&actions, MODEL, &denied)
            .is_err());
    }

    fn fails_with(actions: &[Value], expected: &str) {
        let error = check(actions).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }

    #[test]
    fn witnesses_use_current_manager_indices() {
        let actions = [
            up(PACK, "a1", None),
            json!({"action": "compose_manager_started"}),
            up(PACK, "b2", None),
        ];
        let list = list();
        assert!(list
            .check_live(&actions[..2], MODEL)
            .unwrap_err()
            .is::<MissingDeployment>());
        let (deployed, witnesses) = list.check_lifetime_and_witnesses(&actions, MODEL).unwrap();
        assert_eq!(witnesses, BTreeSet::from([2]));
        assert_eq!(deployed, "prod/pack.yaml@b2");
    }

    #[test]
    fn the_newest_deployment_of_the_key_holder_decides() {
        let actions = [
            up(PACK, "d4", None),
            up(PACK, "a1", Some(&["proxy"])),
            up(PACK, "d4", Some(&["engine"])),
            up("prod/util.yaml", "u1", None),
        ];
        assert_eq!(check(&actions).unwrap(), "prod/pack.yaml@a1");
    }

    #[test]
    fn a_key_holder_from_a_version_that_does_not_serve_the_model_fails() {
        fails_with(
            &[up(PACK, "a1", None), up(PACK, "d4", Some(&["proxy"]))],
            "does not serve",
        );
    }

    #[test]
    fn reviewed_utility_and_bookkeeping_actions_do_not_decide() {
        let actions = [
            up(PACK, "a1", None),
            up("prod/util.yaml", "u1", None),
            down("prod/util.yaml", None),
            json!({"action": "docker_restart", "container": "engine"}),
            json!({"action": "compose_manager_started", "container": "compose-manager"}),
        ];
        check(&actions).unwrap();
    }

    #[test]
    fn a_prune_does_not_decide_or_fail() {
        let actions = [
            up(PACK, "a1", None),
            json!({"action": "docker_clean", "container": null}),
        ];
        assert_eq!(check(&actions).unwrap(), "prod/pack.yaml@a1");
    }

    #[test]
    fn a_cache_eviction_names_a_model_and_does_not_decide_or_fail() {
        let actions = [
            up(PACK, "a1", None),
            json!({"action": "docker_evict", "container": MODEL}),
            json!({"action": "docker_evict", "container": "proxy"}),
        ];
        assert_eq!(check(&actions).unwrap(), "prod/pack.yaml@a1");
    }

    #[test]
    fn every_key_holder_the_log_touches_must_serve_the_model() {
        let mut two = file();
        two["targets"][MODEL]["key_holders"] = json!(["proxy", "proxy-glm"]);
        two["versions"][PACK]["c3"]["serving"][MODEL] = json!(["engine-old", "proxy-glm"]);
        let two = Allowlist::parse(&two.to_string()).unwrap();
        let stale = [
            up(PACK, "d4", Some(&["proxy-glm"])),
            up(PACK, "a1", Some(&["proxy"])),
        ];
        let error = two.check(&stale, MODEL).unwrap_err();
        assert!(
            format!("{error:#}").contains("through key holder proxy-glm"),
            "{error:#}"
        );
        let served = [
            up(PACK, "c3", Some(&["proxy-glm"])),
            up(PACK, "a1", Some(&["proxy"])),
        ];
        assert_eq!(
            two.check(&served, MODEL).unwrap(),
            "prod/pack.yaml@a1, prod/pack.yaml@c3"
        );
    }

    #[test]
    fn a_stopped_key_holder_fails() {
        fails_with(
            &[up(PACK, "a1", None), down(PACK, Some(&["proxy"]))],
            "stopped",
        );
        fails_with(
            &[up(PACK, "a1", None), down("prod/other.yaml", None)],
            "stopped",
        );
    }

    #[test]
    fn a_key_holder_with_no_retained_deployment_fails() {
        fails_with(&[up(PACK, "a1", Some(&["engine"]))], "key holder");
    }

    #[test]
    fn unreviewed_or_unknown_actions_fail_anywhere_in_the_log() {
        let good = up(PACK, "a1", None);
        for (bad, expected) in [
            (up("prod/util.yaml", "u9", None), "unreviewed"),
            (
                json!({"action": "compose_stage", "file": "prod/new.yaml", "file_sha256": "n1"}),
                "unreviewed",
            ),
            (
                up("prod/util.yaml", "u1", Some(&["proxy"])),
                "does not define",
            ),
            (
                json!({"action": "docker_exec", "container": "proxy"}),
                "not understood",
            ),
            (
                json!({"action": "compose_up", "file": PACK}),
                "names no file version",
            ),
        ] {
            fails_with(&[bad.clone(), good.clone()], expected);
            fails_with(&[good.clone(), bad], expected);
        }
    }

    #[test]
    fn a_model_without_a_reviewed_deployment_fails() {
        let error = list()
            .check(&[up(PACK, "a1", None)], "z-ai/glm-5.3-flash")
            .unwrap_err();
        assert!(format!("{error:#}").contains("no reviewed"), "{error:#}");
    }

    #[test]
    fn an_inconsistent_file_is_refused() {
        let edits: [(&str, Value); 5] = [
            ("/schema_version", json!(2)),
            ("/network", json!("devnet")),
            (
                "/versions/prod~1util.yaml/u1",
                json!({
                    "kind": "utility",
                    "services": ["certbot"],
                    "serving": {MODEL: ["certbot"]}
                }),
            ),
            (
                "/versions/prod~1pack.yaml/a1/serving",
                json!({MODEL: ["ghost"]}),
            ),
            (
                "/targets",
                json!({MODEL: {"key_holders": ["engine-old-x"]}}),
            ),
        ];
        for (pointer, value) in edits {
            let mut edited = file();
            *edited.pointer_mut(pointer).unwrap() = value;
            assert!(Allowlist::parse(&edited.to_string()).is_err(), "{pointer}");
        }
        let mut extra = file();
        extra["unexpected"] = json!(1);
        assert!(Allowlist::parse(&extra.to_string()).is_err());
    }

    #[test]
    fn the_compiled_allow_list_parses() {
        compiled().unwrap();
    }
}
