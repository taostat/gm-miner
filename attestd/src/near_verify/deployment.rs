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
const INERT_ACTIONS: [&str; 6] = [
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
    #[serde(default)]
    compose_manager_images: BTreeSet<String>,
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

/// A compose version described by a registry lease.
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
    image: Option<&'a str>,
}

impl<'a> Action<'a> {
    fn parse(value: &'a Value) -> Result<Self> {
        let text = |name| value.get(name).and_then(Value::as_str);
        let kind = text("action").context("compose-manager action has no kind")?;
        let services = match value.get("services") {
            None | Some(Value::Null) => None,
            Some(Value::Array(names)) => {
                let names = names
                    .iter()
                    .map(|name| name.as_str().context("service name is not a string"))
                    .collect::<Result<BTreeSet<_>>>()?;
                (!names.is_empty()).then_some(names)
            }
            Some(_) => bail!("compose-manager {kind} services is not a list"),
        };
        let optional_text = |name: &str| match value.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.as_str())),
            Some(_) => bail!("compose-manager {kind} {name} is not a string"),
        };
        Ok(Self {
            kind,
            file: optional_text("file")?,
            sha: optional_text("file_sha256")?,
            services,
            image: optional_text("image")?,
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
#[error("no retained action leaves a {0} key holder deployed")]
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
        ensure!(
            list.compose_manager_images.iter().all(|image| {
                image
                    .strip_prefix("nearaidev/compose-manager@sha256:")
                    .is_some_and(|digest| {
                        digest.len() == 64
                            && digest
                                .bytes()
                                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    })
            }),
            "NEAR compose allow-list contains an invalid compose-manager image digest"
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
        ensure!(
            purpose == PolicyUse::Predecessor || !candidate.compose_manager_images.is_empty(),
            "signed deployment policy has no reviewed compose-manager image digests"
        );
        let earlier = purpose == PolicyUse::Predecessor && candidate.revision < base.revision;
        let same_models = candidate.targets.keys().eq(base.targets.keys());
        let includes_compiled_holders = base.targets.iter().all(|(model, target)| {
            candidate
                .targets
                .get(model)
                .is_some_and(|signed| target.key_holders.is_subset(&signed.key_holders))
        });
        ensure!(
            same_models
                && includes_compiled_holders
                && candidate.added_holders_use_compiled_paths(base)
                && candidate.network == base.network
                && candidate.compose_repo == base.compose_repo
                && (candidate.revision > base.revision || raw == ALLOWLIST || earlier),
            "signed deployment policy changed the pinned targets, network, repository or revision"
        );
        Ok(candidate)
    }

    /// Whether every path serving a model through a new holder identifies one
    /// exact compiled holder as its predecessor.
    fn added_holders_use_compiled_paths(&self, base: &Self) -> bool {
        for (model, signed) in &self.targets {
            let Some(compiled) = base.targets.get(model) else {
                return false;
            };
            for holder in signed.key_holders.difference(&compiled.key_holders) {
                let mut predecessor = None;
                for versions in self.versions.values() {
                    let serves_through = |holder: &String| {
                        versions
                            .values()
                            .any(|version| version.serves(model, holder))
                    };
                    if serves_through(holder) {
                        let mut predecessors = compiled
                            .key_holders
                            .iter()
                            .filter(|predecessor| serves_through(predecessor));
                        let (Some(only), None) = (predecessors.next(), predecessors.next()) else {
                            return false;
                        };
                        if predecessor.replace(only).is_some_and(|old| old != only) {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }

    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    #[cfg(test)]
    pub fn check(&self, actions: &[Value], model: &str) -> Result<String> {
        let actions = parse_actions(actions)?;
        self.check_actions(&actions)?;
        Ok(self.check_parsed(&actions, model)?.0)
    }

    /// The deployed `path@sha` list, plus the indices of the actions that witness it.
    fn check_parsed(
        &self,
        actions: &[Action<'_>],
        model: &str,
    ) -> Result<(String, BTreeSet<usize>)> {
        let target = self
            .targets
            .get(model)
            .with_context(|| format!("no reviewed NEAR deployment serves {model}"))?;
        let mut deployed = BTreeSet::new();
        let mut witnesses = BTreeSet::new();
        for holder in &target.key_holders {
            let Some(latest) = actions
                .iter()
                .rposition(|action| self.touches(action, holder))
            else {
                continue;
            };
            let retired = actions[latest].kind == "compose_down";
            let (up, role) = if retired {
                let up = self.up_before(actions, latest, holder)?;
                (up, format!("key holder {holder} before compose_down"))
            } else {
                (latest, format!("key holder {holder}"))
            };
            witnesses.insert(latest);
            witnesses.insert(up);
            let (path, sha, version) = self.deployed(&actions[up], &role)?;
            ensure!(
                version.serves(model, holder),
                "{path}@{sha} does not serve {model} through key holder {holder}"
            );
            if !retired {
                deployed.insert(format!("{path}@{sha}"));
            }
        }
        if deployed.is_empty() {
            return Err(MissingDeployment(model.to_owned()).into());
        }
        Ok((
            deployed.into_iter().collect::<Vec<_>>().join(", "),
            witnesses,
        ))
    }

    pub(super) fn check_live(&self, actions: &[Value], model: &str) -> Result<String> {
        let parsed = parse_actions(actions)?;
        self.check_actions(&parsed)?;
        let (start, _) = lifetime_start(actions).context("no deployment manager start")?;
        Ok(self.check_parsed(&parsed[start..], model)?.0)
    }

    pub(super) fn check_lifetime_and_witnesses(
        &self,
        actions: &[Value],
        model: &str,
    ) -> Result<(String, BTreeSet<usize>)> {
        let parsed = parse_actions(actions)?;
        self.check_actions(&parsed)?;
        let (start, _) = lifetime_start(actions).context("no deployment manager start")?;
        let (deployed, witnesses) = self.check_parsed(&parsed[start..], model)?;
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

    /// The latest `compose_up` touching `holder` before the stop at `down`.
    fn up_before(&self, actions: &[Action<'_>], down: usize, holder: &str) -> Result<usize> {
        actions[..down]
            .iter()
            .rposition(|action| action.kind == "compose_up" && self.touches(action, holder))
            .with_context(|| {
                format!("compose_down for key holder {holder} has no earlier touching compose_up")
            })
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

    /// Whether this exact path and digest already have a reviewed description.
    pub(super) fn reviews(&self, path: &str, sha: &str) -> bool {
        self.version(path, sha).is_some()
    }

    /// Return a private policy copy that includes eligible leased compose versions.
    pub(super) fn with_leases(
        &self,
        leases: impl IntoIterator<Item = (String, String, LeasedVersion)>,
    ) -> Result<Self> {
        let mut merged = self.clone();
        for (path, sha, LeasedVersion(version)) in leases {
            ensure!(
                version
                    .serving
                    .keys()
                    .all(|model| self.targets.contains_key(model)),
                "leased deployment names an unreviewed model target"
            );
            merged
                .versions
                .entry(path)
                .or_default()
                .entry(sha)
                .or_insert(version);
        }
        ensure!(
            merged.added_holders_use_compiled_paths(compiled()?),
            "leased deployment uses an added key holder without one exact compiled predecessor"
        );
        Ok(merged)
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
        if action.kind != "compose_manager_started" {
            ensure!(
                action.image.is_none(),
                "compose-manager {} unexpectedly names an image",
                action.kind
            );
        }
        // Up and stage must supply a version. A version on any other
        // event is optional, but must still match a reviewed version.
        if action.sha.is_some() || matches!(action.kind, "compose_up" | "compose_stage") {
            let (Some(path), Some(sha)) = (action.file, action.sha) else {
                bail!("compose-manager {} names no file version", action.kind);
            };
            let version = self
                .version(path, sha)
                .with_context(|| format!("{} of unreviewed {path}@{sha}", action.kind))?;
            if let Some(services) = &action.services {
                // A stage starts nothing, so it may name a sibling version's service.
                let staged = action.kind == "compose_stage";
                ensure!(
                    services.iter().all(|service| {
                        version.services.contains(*service)
                            || (staged && self.path_defines(path, service))
                    }),
                    "{} of {path}@{sha} names a service it does not define",
                    action.kind
                );
            }
        } else if action.kind == "compose_down"
            || action.file.is_some()
            || action.services.is_some()
        {
            let path = action
                .file
                .with_context(|| format!("{} names no file", action.kind))?;
            ensure!(
                self.versions
                    .get(path)
                    .is_some_and(|versions| !versions.is_empty()),
                "{} of unreviewed {path}",
                action.kind
            );
            if let Some(services) = &action.services {
                ensure!(
                    services
                        .iter()
                        .all(|service| self.path_defines(path, service)),
                    "{} of {path} names a service it does not define",
                    action.kind
                );
            }
        }
        match action.kind {
            "compose_manager_started" => {
                if self.compose_manager_images.is_empty() {
                    return Ok(());
                }
                let image = action
                    .image
                    .context("compose-manager start has no image digest")?;
                ensure!(
                    self.compose_manager_images.contains(image),
                    "compose-manager image {image} is not reviewed"
                );
                Ok(())
            }
            // A clean prunes only stopped containers and unused images and
            // volumes; an evict deletes one model's cache (its `container` is a
            // model id) and refuses while that model is served.
            "compose_up" | "compose_stage" | "compose_down" | "docker_restart" | "docker_clean"
            | "docker_evict" => Ok(()),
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
        self.path_defines(path, service)
    }

    fn path_defines(&self, path: &str, service: &str) -> bool {
        self.versions.get(path).is_some_and(|versions| {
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
    const GLM_MODEL: &str = "z-ai/glm-5.3-flash";
    const PACK: &str = "prod/pack.yaml";
    const GLM_POLICY: &str = include_str!("../../tests/fixtures/near/glm-holders-policy.json");
    const GLM_PATH: &str = "prod/glm-5.3-flash-vllm-pd2x2.yaml";
    const MANAGER_IMAGE: &str = "nearaidev/compose-manager@sha256:ae4332fdb0bfccf6410bc153a58d0b72a596a989cbb98fd5b6461fe32e079814";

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

    fn two_holder_list() -> Allowlist {
        let mut two = file();
        two["targets"][MODEL]["key_holders"] = json!(["proxy", "proxy-glm"]);
        two["versions"][PACK]["c3"]["serving"][MODEL] = json!(["engine-old", "proxy-glm"]);
        Allowlist::parse(&two.to_string()).unwrap()
    }

    fn up(path: &str, sha: &str, services: Option<&[&str]>) -> Value {
        json!({"action": "compose_up", "file": path, "file_sha256": sha, "services": services})
    }

    fn stage(path: &str, sha: &str, services: Option<&[&str]>) -> Value {
        json!({"action": "compose_stage", "file": path, "file_sha256": sha, "services": services})
    }

    fn down(path: &str, services: Option<&[&str]>) -> Value {
        json!({"action": "compose_down", "file": path, "services": services})
    }

    fn glm_actions_19() -> Vec<Value> {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/near/glm-actions-19aea169.json"
        ))
        .unwrap()
    }

    fn glm_actions_78() -> Vec<Value> {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/near/glm-actions-78ca8618.json"
        ))
        .unwrap()
    }

    fn check(actions: &[Value]) -> Result<String> {
        list().check(actions, MODEL)
    }

    fn reviewed_targets_fail(policy: &Value) {
        let raw = policy.to_string();
        for purpose in [PolicyUse::Current, PolicyUse::Predecessor] {
            let error = Allowlist::reviewed(&raw, purpose).unwrap_err();
            assert!(format!("{error:#}").contains("pinned targets"), "{error:#}");
        }
    }

    fn fails_with(actions: &[Value], expected: &str) {
        let error = check(actions).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }

    #[test]
    fn a_signed_policy_keeps_compiled_models_and_adds_holders_only() {
        const SHA: &str = "46d1111caae772f042f7a4dd21690c93d736b8d866547ca2f22e056a2b266145";
        let accepted = Allowlist::reviewed(GLM_POLICY, PolicyUse::Current).unwrap();
        // The next survey must be able to renew from the expanded policy.
        Allowlist::reviewed(GLM_POLICY, PolicyUse::Predecessor).unwrap();
        // The replica log starts both together, so either one could mask a missing holder.
        for holder in ["proxy-glm53-a", "proxy-glm53-b"] {
            let actions = [up(GLM_PATH, SHA, Some(&[holder]))];
            assert_eq!(
                accepted.check(&actions, GLM_MODEL).unwrap(),
                format!("{GLM_PATH}@{SHA}")
            );
        }

        let original: Value = serde_json::from_str(GLM_POLICY).unwrap();
        let mut missing_holder = original.clone();
        missing_holder["targets"][GLM_MODEL]["key_holders"] =
            json!(["proxy-glm53-a", "proxy-glm53-b"]);
        reviewed_targets_fail(&missing_holder);

        let mut added_model = original.clone();
        let added_model_name = "example/extra-model";
        added_model["versions"][GLM_PATH][SHA]["serving"][added_model_name] =
            json!(["proxy-glm53-a"]);
        added_model["targets"][added_model_name] = json!({"key_holders": ["proxy-glm53-a"]});
        reviewed_targets_fail(&added_model);

        let mut removed_model = original;
        let removed = removed_model["targets"]
            .as_object_mut()
            .unwrap()
            .remove(GLM_MODEL);
        assert!(removed.is_some());
        reviewed_targets_fail(&removed_model);
    }

    #[test]
    fn compose_manager_start_images_must_be_listed_by_the_signed_policy() {
        const SHA: &str = "46d1111caae772f042f7a4dd21690c93d736b8d866547ca2f22e056a2b266145";
        let policy = Allowlist::reviewed(GLM_POLICY, PolicyUse::Current).unwrap();

        let actions = [
            json!({"action": "compose_manager_started", "image": MANAGER_IMAGE}),
            up(GLM_PATH, SHA, Some(&["proxy-glm53-a"])),
        ];
        let result = policy.check_live(&actions, GLM_MODEL);
        assert!(result.is_ok(), "{result:?}");

        for start in [
            json!({"action": "compose_manager_started", "image": "nearaidev/compose-manager@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}),
            json!({"action": "compose_manager_started"}),
            json!({"action": "compose_manager_started", "image": 7}),
        ] {
            let actions = [start, up(GLM_PATH, SHA, Some(&["proxy-glm53-a"]))];
            assert!(policy.check_live(&actions, GLM_MODEL).is_err());
        }

        let unexpected = [
            json!({"action": "compose_manager_started", "image": MANAGER_IMAGE}),
            json!({"action": "compose_up", "file": GLM_PATH, "file_sha256": SHA, "services": ["proxy-glm53-a"], "image": "nearaidev/compose-manager@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}),
        ];
        assert!(policy.check_live(&unexpected, GLM_MODEL).is_err());
    }

    #[test]
    fn a_leased_version_does_not_authorize_an_unpinned_compose_manager_image() {
        const LEASED_PATH: &str = GLM_PATH;
        const LEASED_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const UNKNOWN_IMAGE: &str = "nearaidev/compose-manager@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let policy = Allowlist::reviewed(GLM_POLICY, PolicyUse::Current).unwrap();
        let leased = LeasedVersion::parse(json!({
            "kind": "serving",
            "services": ["proxy-glm53-a"],
            "serving": {GLM_MODEL: ["proxy-glm53-a"]},
        }))
        .unwrap();
        let merged = policy
            .with_leases([(LEASED_PATH.into(), LEASED_SHA.into(), leased)])
            .unwrap();
        assert!(merged.version(LEASED_PATH, LEASED_SHA).is_some());

        let actions = [
            json!({"action": "compose_manager_started", "image": UNKNOWN_IMAGE}),
            up(LEASED_PATH, LEASED_SHA, Some(&["proxy-glm53-a"])),
        ];
        let error = merged.check_live(&actions, GLM_MODEL).unwrap_err();
        assert!(format!("{error:#}").contains("not reviewed"), "{error:#}");
    }

    #[test]
    fn leasing_a_glm_version_restores_only_that_version_and_checks_the_whole_log() {
        const SHA: &str = "46d1111caae772f042f7a4dd21690c93d736b8d866547ca2f22e056a2b266145";
        let signed = Allowlist::reviewed(GLM_POLICY, PolicyUse::Current).unwrap();
        let mut raw: Value = serde_json::from_str(GLM_POLICY).unwrap();
        let scope = raw["versions"][GLM_PATH]
            .as_object_mut()
            .unwrap()
            .remove(SHA)
            .unwrap();
        let lease = || {
            (
                GLM_PATH.into(),
                SHA.into(),
                LeasedVersion::parse(scope.clone()).unwrap(),
            )
        };
        let policy = Allowlist::reviewed(&raw.to_string(), PolicyUse::Current).unwrap();
        let actions = glm_actions_19();
        let merged = policy.with_leases([lease()]).unwrap();
        assert!(!policy.reviews(GLM_PATH, SHA));
        assert_eq!(merged, signed);
        assert_eq!(
            merged.check_live(&actions, GLM_MODEL).unwrap(),
            format!("{GLM_PATH}@{SHA}")
        );

        // A stage can name a sibling service. An up or a versioned stop cannot.
        let sibling = "proxy-glm53";
        let mut history = vec![stage(GLM_PATH, SHA, Some(&[sibling]))];
        history.extend(actions);
        assert!(merged.check_live(&history, GLM_MODEL).is_ok());
        for kind in ["compose_up", "compose_down"] {
            history[0]["action"] = json!(kind);
            let error = merged.check_live(&history, GLM_MODEL).unwrap_err();
            assert!(error.to_string().contains("does not define"), "{error:#}");
        }

        // Without the signed holder change the same log retires the sole holder.
        raw["targets"][GLM_MODEL]["key_holders"] = json!([sibling]);
        let original = Allowlist::reviewed(&raw.to_string(), PolicyUse::Current).unwrap();
        let merged = original.with_leases([lease()]).unwrap();
        let error = merged.check_live(&history[1..], GLM_MODEL).unwrap_err();
        assert!(error.is::<MissingDeployment>(), "{error:#}");
    }

    #[test]
    fn a_leased_version_cannot_bypass_added_holder_predecessor_rules() {
        const LEASED_PATH: &str = "prod/unrelated.yaml";
        const LEASED_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        let policy = Allowlist::reviewed(GLM_POLICY, PolicyUse::Current).unwrap();
        let leased = LeasedVersion::parse(json!({
            "kind": "serving",
            "services": ["proxy-glm53-a"],
            "serving": {GLM_MODEL: ["proxy-glm53-a"]},
        }))
        .unwrap();
        let error = policy
            .with_leases([(LEASED_PATH.into(), LEASED_SHA.into(), leased)])
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("exact compiled predecessor"),
            "{error:#}"
        );
    }

    #[test]
    fn every_presented_manager_image_must_be_listed_even_after_restart() {
        const OLD_SHA: &str = "1c92e074af96b33f7dd7d12482c79700fd022d515f80860c1d6612c93e6b6e3d";
        const SHA: &str = "46d1111caae772f042f7a4dd21690c93d736b8d866547ca2f22e056a2b266145";
        const OLD_IMAGE: &str = "nearaidev/compose-manager@sha256:a0c073085684e12e19f31bb279fc8da663a374199bfecc47b04167ae79eaa766";

        let mut raw: Value = serde_json::from_str(GLM_POLICY).unwrap();
        raw["compose_manager_images"] = json!([OLD_IMAGE, MANAGER_IMAGE]);
        let policy = Allowlist::reviewed(&raw.to_string(), PolicyUse::Current).unwrap();
        let actions = [
            json!({"action": "compose_manager_started", "image": OLD_IMAGE}),
            up(GLM_PATH, OLD_SHA, Some(&["proxy-glm53"])),
            json!({"action": "compose_manager_started", "image": MANAGER_IMAGE}),
            up(GLM_PATH, SHA, Some(&["proxy-glm53-a"])),
        ];

        let result = policy.check_live(&actions, GLM_MODEL);
        assert!(result.is_ok(), "{result:?}");

        raw["compose_manager_images"] = json!([MANAGER_IMAGE]);
        let policy = Allowlist::reviewed(&raw.to_string(), PolicyUse::Current).unwrap();
        assert!(policy.check_live(&actions, GLM_MODEL).is_err());

        let missing_historical_image = [
            json!({"action": "compose_manager_started"}),
            json!({"action": "compose_manager_started", "image": MANAGER_IMAGE}),
            up(GLM_PATH, SHA, Some(&["proxy-glm53-a"])),
        ];
        assert!(policy
            .check_live(&missing_historical_image, GLM_MODEL)
            .unwrap_err()
            .to_string()
            .contains("no image digest"));
    }

    #[test]
    fn a_current_signed_policy_must_name_compose_manager_images() {
        let mut policy: Value = serde_json::from_str(GLM_POLICY).unwrap();
        policy
            .as_object_mut()
            .unwrap()
            .remove("compose_manager_images");
        assert!(Allowlist::reviewed(&policy.to_string(), PolicyUse::Current).is_err());
        assert!(Allowlist::reviewed(&policy.to_string(), PolicyUse::Predecessor).is_ok());
    }

    #[test]
    fn added_holders_must_share_a_path_with_a_compiled_holder() {
        // The fixture serves proxy-glm53-a and -b on a path that also serves
        // through the compiled proxy-glm53 holder.
        let policy = Allowlist::reviewed(GLM_POLICY, PolicyUse::Current).unwrap();

        let mut unrelated: Value = serde_json::from_str(GLM_POLICY).unwrap();
        // The valid path for -a cannot qualify a second path where the
        // compiled holder serves only Qwen.
        let scope = json!({
            "kind": "serving",
            "services": ["proxy-glm53", "proxy-glm53-a"],
            "serving": {GLM_MODEL: ["proxy-glm53-a"], MODEL: ["proxy-glm53"]},
        });
        unrelated["versions"]["prod/unrelated.yaml"]["u1"] = scope.clone();
        reviewed_targets_fail(&unrelated);

        // A version absent from the signed revision is rejected even on a
        // path where the holder rename itself is authorised.
        let sha = "ab".repeat(32);
        let actions = [
            json!({"action": "compose_manager_started", "image": MANAGER_IMAGE}),
            up(GLM_PATH, &sha, Some(&["proxy-glm53-a"])),
        ];
        assert!(policy
            .check_live(&actions, GLM_MODEL)
            .unwrap_err()
            .to_string()
            .contains("unreviewed"));
    }

    #[test]
    fn an_added_holder_must_have_one_unambiguous_compiled_predecessor_per_path() {
        let mut base_policy = file();
        base_policy["targets"][MODEL]["key_holders"] = json!(["proxy", "proxy-glm"]);
        base_policy["versions"][PACK]["c3"]["serving"][MODEL] = json!(["engine-old", "proxy-glm"]);
        let old_glm_version = base_policy["versions"][PACK]
            .as_object_mut()
            .unwrap()
            .remove("c3")
            .unwrap();
        base_policy["versions"]["prod/glm.yaml"]["c3"] = old_glm_version.clone();
        let base = Allowlist::parse(&base_policy.to_string()).unwrap();

        let mut candidate_policy = base_policy.clone();
        candidate_policy["targets"][MODEL]["key_holders"] =
            json!(["proxy", "proxy-glm", "proxy-new"]);
        candidate_policy["versions"][PACK]["e5"] = serving(&["proxy-new"], &["proxy-new"]);
        let candidate = Allowlist::parse(&candidate_policy.to_string()).unwrap();
        assert!(candidate.added_holders_use_compiled_paths(&base));

        let mut conflicting_paths = candidate_policy.clone();
        conflicting_paths["versions"]["prod/glm.yaml"]["g7"] =
            serving(&["proxy-new"], &["proxy-new"]);
        let conflicting = Allowlist::parse(&conflicting_paths.to_string()).unwrap();
        assert!(!conflicting.added_holders_use_compiled_paths(&base));

        // Once both compiled holders appear on that path, the policy no
        // longer says which old holder proxy-new replaces.
        candidate_policy["versions"][PACK]["f6"] = old_glm_version;
        let ambiguous = Allowlist::parse(&candidate_policy.to_string()).unwrap();
        assert!(!ambiguous.added_holders_use_compiled_paths(&base));
    }

    #[test]
    fn holder_changes_preserve_network_repository_and_revision_checks() {
        let original: Value = serde_json::from_str(GLM_POLICY).unwrap();
        for (field, value) in [
            ("network", json!("testnet")),
            ("compose_repo", json!("example/other-repo")),
            ("revision", json!(compiled().unwrap().revision())),
        ] {
            let mut policy = original.clone();
            policy[field] = value;
            let raw = policy.to_string();
            Allowlist::parse(&raw).unwrap();
            for purpose in [PolicyUse::Current, PolicyUse::Predecessor] {
                assert!(Allowlist::reviewed(&raw, purpose).is_err(), "{field}");
            }
        }
    }

    #[test]
    fn a_policy_with_added_holders_verifies_both_glm_replica_logs() {
        let policy = Allowlist::reviewed(GLM_POLICY, PolicyUse::Current).unwrap();
        let renamed = glm_actions_19();
        let unchanged = glm_actions_78();
        assert!(policy.check_live(&renamed, GLM_MODEL).is_ok());
        assert!(policy.check_live(&unchanged, GLM_MODEL).is_ok());

        let compiled_error = compiled()
            .unwrap()
            .check_live(&renamed, GLM_MODEL)
            .unwrap_err();
        assert!(
            format!("{compiled_error:#}")
                .contains("unreviewed prod/glm-5.3-flash-vllm-pd2x2.yaml@"),
            "{compiled_error:#}"
        );

        let mut old_targets: Value = serde_json::from_str(GLM_POLICY).unwrap();
        old_targets["targets"][GLM_MODEL]["key_holders"] = json!(["proxy-glm53"]);
        // A newer policy can also keep the compiled holders unchanged.
        let raw = old_targets.to_string();
        Allowlist::reviewed(&raw, PolicyUse::Predecessor).unwrap();
        let old_targets = Allowlist::reviewed(&raw, PolicyUse::Current).unwrap();
        let retired_error = old_targets.check_live(&renamed, GLM_MODEL).unwrap_err();
        assert!(retired_error.is::<MissingDeployment>(), "{retired_error:#}");
    }

    #[test]
    fn a_signed_policy_accepts_the_0baa_pd2x2_version_for_both_holders() {
        const SHA: &str = "0baa338087f3b6b0c17fc015c756cdd6f38b66b721f67ca916121a52efb3a23c";

        let policy = Allowlist::reviewed(GLM_POLICY, PolicyUse::Current).unwrap();
        let actions = [
            json!({"action": "compose_manager_started", "image": MANAGER_IMAGE}),
            up(GLM_PATH, SHA, Some(&["proxy-glm53-a", "proxy-glm53-b"])),
        ];
        assert_eq!(
            policy.check_live(&actions, GLM_MODEL).unwrap(),
            format!("{GLM_PATH}@{SHA}")
        );

        let mut without_version: Value = serde_json::from_str(GLM_POLICY).unwrap();
        without_version["versions"][GLM_PATH]
            .as_object_mut()
            .unwrap()
            .remove(SHA);
        let without_version =
            Allowlist::reviewed(&without_version.to_string(), PolicyUse::Current).unwrap();
        let error = without_version.check_live(&actions, GLM_MODEL).unwrap_err();
        assert!(
            format!("{error:#}").contains(&format!("unreviewed {GLM_PATH}@{SHA}")),
            "{error:#}"
        );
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
    fn an_empty_services_list_uses_the_compose_default_selection() {
        fails_with(
            &[up(PACK, "a1", Some(&["proxy"])), up(PACK, "d4", Some(&[]))],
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
    fn a_stage_may_name_a_service_from_a_sibling_version() {
        let mut scope = file();
        scope["versions"][PACK]["a1"]["services"] = json!(["engine", "proxy"]);
        scope["versions"][PACK]["b2"]["services"] = json!(["engine", "proxy", "sibling-only"]);
        let list = Allowlist::parse(&scope.to_string()).unwrap();
        let actions = [
            up(PACK, "a1", Some(&["proxy"])),
            stage(PACK, "a1", Some(&["sibling-only"])),
        ];
        assert!(list.check(&actions, MODEL).is_ok());
    }

    #[test]
    fn every_staged_service_must_be_reviewed_for_that_path() {
        // Only prod/util.yaml defines certbot.
        for service in ["unknown", "certbot"] {
            fails_with(
                &[
                    up(PACK, "a1", Some(&["proxy"])),
                    stage(PACK, "a1", Some(&["engine", service])),
                ],
                "does not define",
            );
        }
    }

    #[test]
    fn a_compose_up_cannot_name_a_sibling_only_service() {
        let mut scope = file();
        scope["versions"][PACK]["a1"]["services"] = json!(["engine", "proxy"]);
        scope["versions"][PACK]["b2"]["services"] = json!(["engine", "proxy", "sibling-only"]);
        let list = Allowlist::parse(&scope.to_string()).unwrap();
        let actions = [
            up(PACK, "a1", Some(&["proxy"])),
            up(PACK, "a1", Some(&["engine", "sibling-only"])),
        ];
        let error = list.check(&actions, MODEL).unwrap_err();
        assert!(
            format!("{error:#}").contains("does not define"),
            "{error:#}"
        );
    }

    #[test]
    fn every_key_holder_the_log_touches_must_serve_the_model() {
        let mut two = file();
        two["targets"][MODEL]["key_holders"] = json!(["proxy", "proxy-glm"]);
        two["versions"][PACK]["c3"]["serving"][MODEL] = json!(["engine-old", "proxy-glm"]);
        let two = Allowlist::parse(&two.to_string()).unwrap();
        let stale = [
            // b2 serves this model through proxy alone, even though it defines both.
            up(PACK, "b2", Some(&["proxy-glm"])),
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
    fn a_down_after_a_reviewed_up_is_allowed_when_another_holder_is_up() {
        let two = two_holder_list();
        let actions = [
            json!({"action": "compose_manager_started"}),
            up(PACK, "c3", Some(&["proxy-glm"])),
            down(PACK, Some(&["proxy-glm"])),
            up(PACK, "a1", Some(&["proxy"])),
            json!({"action": "docker_restart", "container": "proxy-glm"}),
        ];
        let (deployed, witnesses) = two.check_lifetime_and_witnesses(&actions, MODEL).unwrap();
        assert_eq!(deployed, "prod/pack.yaml@a1");
        assert_eq!(witnesses, BTreeSet::from([1, 2, 3]));
        assert_eq!(two.check_live(&actions, MODEL).unwrap(), deployed);
    }

    #[test]
    fn a_path_wide_down_uses_touching_ups_for_each_holder() {
        let two = two_holder_list();
        let actions = [
            json!({"action": "compose_manager_started"}),
            up(PACK, "c3", Some(&["proxy-glm"])),
            up(PACK, "a1", Some(&["proxy"])),
            down(PACK, None),
            up(PACK, "a1", Some(&["proxy"])),
        ];
        let (deployed, witnesses) = two.check_lifetime_and_witnesses(&actions, MODEL).unwrap();
        assert_eq!(deployed, "prod/pack.yaml@a1");
        assert_eq!(witnesses, BTreeSet::from([1, 3, 4]));
    }

    #[test]
    fn optional_file_versions_and_stop_services_follow_the_reviewed_path() {
        let two = two_holder_list();
        let old = up(PACK, "c3", Some(&["proxy-glm"]));
        let current = up(PACK, "a1", Some(&["proxy"]));
        let check_stop = |stop: Value| two.check(&[old.clone(), stop, current.clone()], MODEL);
        let mut stop = down(PACK, Some(&["proxy-glm"]));
        stop["file_sha256"] = json!("c3");
        assert_eq!(check_stop(stop.clone()).unwrap(), "prod/pack.yaml@a1");
        for invalid in [json!("unknown"), json!("u1"), json!(12)] {
            stop["file_sha256"] = invalid;
            assert!(check_stop(stop.clone()).is_err());
        }
        assert!(check_stop(down(PACK, Some(&["proxy-glm", "certbot"]))).is_err());
        assert!(check_stop(down("prod/util.yaml", Some(&["proxy-glm"]))).is_err());
        for kind in ["docker_clean", "docker_restart", "dstack_agent_start"] {
            let mut event = json!({"action": kind, "file": PACK, "file_sha256": "a1"});
            check(&[current.clone(), event.clone()]).unwrap();
            event["file_sha256"] = json!("unknown");
            fails_with(&[current.clone(), event], "unreviewed");
        }
    }

    #[test]
    fn digestless_actions_still_require_reviewed_paths_and_services() {
        let good = up(PACK, "a1", None);
        for event in [
            json!({"action":"docker_restart", "file":PACK, "services":["unknown"]}),
            json!({"action":"docker_clean", "services":["proxy"]}),
            json!({"action":"compose_down", "services":[]}),
            down("prod/other.yaml", None),
        ] {
            assert!(check(&[event.clone(), good.clone()]).is_err(), "{event}");
        }
        check(&[
            json!({"action":"docker_restart", "file":PACK, "services":["proxy"]}),
            good,
        ])
        .unwrap();
    }

    #[test]
    fn a_down_without_an_earlier_touching_up_fails() {
        let two = two_holder_list();
        let error = two
            .check(
                &[
                    up(PACK, "a1", Some(&["proxy"])),
                    down(PACK, Some(&["proxy-glm"])),
                ],
                MODEL,
            )
            .unwrap_err();
        assert!(
            format!("{error:#}").contains(
                "compose_down for key holder proxy-glm has no earlier touching compose_up"
            ),
            "{error:#}"
        );
    }

    #[test]
    fn a_down_after_an_unreviewed_up_fails() {
        let two = two_holder_list();
        let error = two
            .check(
                &[
                    up(PACK, "unknown", Some(&["proxy-glm"])),
                    down(PACK, Some(&["proxy-glm"])),
                    up(PACK, "a1", Some(&["proxy"])),
                ],
                MODEL,
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains("unreviewed"), "{error:#}");
    }

    #[test]
    fn a_down_after_an_up_that_does_not_serve_the_holder_fails() {
        let two = two_holder_list();
        let error = two
            .check(
                &[
                    // Only the latest touching up counts, even if an earlier one served.
                    up(PACK, "c3", Some(&["proxy-glm"])),
                    up(PACK, "a1", Some(&["proxy-glm"])),
                    down(PACK, Some(&["proxy-glm"])),
                    up(PACK, "a1", Some(&["proxy"])),
                ],
                MODEL,
            )
            .unwrap_err();
        assert!(
            format!("{error:#}")
                .contains("does not serve Qwen/Qwen3.8-27B through key holder proxy-glm"),
            "{error:#}"
        );
    }

    #[test]
    fn a_replica_with_only_a_retired_holder_fails_as_missing_deployment() {
        let error = check(&[up(PACK, "a1", None), down(PACK, Some(&["proxy"]))]).unwrap_err();
        assert!(error.is::<MissingDeployment>(), "{error:#}");
    }

    #[test]
    fn a_path_wide_down_retires_the_only_holder() {
        let error = check(&[up(PACK, "a1", None), down(PACK, None)]).unwrap_err();
        assert!(error.is::<MissingDeployment>(), "{error:#}");
        fails_with(
            &[up(PACK, "a1", None), down("prod/other.yaml", None)],
            "unreviewed",
        );
    }

    #[test]
    fn an_unreviewed_latest_up_still_fails() {
        fails_with(
            &[up(PACK, "a1", None), up(PACK, "unknown", Some(&["proxy"]))],
            "unreviewed",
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
            (stage(PACK, "unknown", Some(&["engine"])), "unreviewed"),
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
            (
                json!({"action": "compose_stage", "file": PACK}),
                "names no file version",
            ),
            (
                json!({"action": "compose_stage", "file_sha256": "a1"}),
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
