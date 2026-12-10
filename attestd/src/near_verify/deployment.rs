//! The reviewed compose version behind a replica's key-holding proxy.
//!
//! The launcher compose only starts NEAR's compose-manager; the services that
//! hold the model key and run the model are deployed after boot by NEAR's
//! signed pipeline and recorded in the manager's quoted action log. That log is
//! not measured into RTMR3, and any container with `dstack.sock` can request a
//! quote, so this check monitors NEAR's deployments for drift from an
//! allow-list that gm-provider-audit emits offline from the reviewed compose
//! files. Each key-holding proxy the log touches must come from a version
//! reviewed to serve the model.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::Value;

pub(super) const ALLOWLIST: &str = include_str!("../../references/near/compose-allowlist.json");
const SCHEMA_VERSION: u32 = 1;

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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowlist {
    schema_version: u32,
    network: String,
    revision: u64,
    #[serde(rename = "compose_repo")]
    _compose_repo: String,
    versions: Versions,
    targets: BTreeMap<String, Target>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    /// Runs services in at least one model's serving chain.
    Serving,
    /// Shown inert from its content: no host sockets, privileges or devices.
    Utility,
}

#[derive(Debug, Deserialize)]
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

#[derive(Debug, Deserialize)]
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

    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Check a replica's action log for `model`, and return the reviewed
    /// version that last deployed its key-holding proxy.
    ///
    /// Every recorded action must be known and every deployed or staged
    /// version reviewed. The newest action touching a key holder must bring
    /// up a version that serves `model` through that key holder. The rest of
    /// the serving chain is NEAR's deployment, not checked here.
    ///
    /// # Errors
    ///
    /// Returns an error naming the first action that fails.
    pub fn check(&self, actions: &[Value], model: &str) -> Result<String> {
        let target = self
            .targets
            .get(model)
            .with_context(|| format!("no reviewed NEAR deployment serves {model}"))?;
        let actions = actions
            .iter()
            .map(Action::parse)
            .collect::<Result<Vec<_>>>()?;
        for action in &actions {
            self.check_action(action)?;
        }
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
        ensure!(
            !deployed.is_empty(),
            "no retained action deployed a {model} key holder"
        );
        Ok(deployed.into_iter().collect::<Vec<_>>().join(", "))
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

    fn fails_with(actions: &[Value], expected: &str) {
        let error = check(actions).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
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
                json!({"kind": "utility", "services": ["certbot"], "serving": {MODEL: ["certbot"]}}),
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
