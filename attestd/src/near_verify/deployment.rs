//! Which reviewed compose version serves a model on a replica.
//!
//! The launcher compose only starts NEAR's compose-manager; the services that
//! hold the model key and run the model are deployed after boot and recorded
//! in the manager's quote-authenticated action log. That log is checked
//! against an allow-list emitted offline by gm-provider-audit from the
//! reviewed compose files.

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

/// file -> file sha256 -> every service that version defines.
type Reviewed = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowlist {
    schema_version: u32,
    reviewed: Reviewed,
    targets: BTreeMap<String, Target>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    /// The services a request for this model passes through.
    serving: BTreeSet<String>,
    /// file -> the reviewed versions that serve this model.
    versions: BTreeMap<String, BTreeSet<String>>,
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
}

impl Allowlist {
    /// Parse and check an allow-list file.
    ///
    /// # Errors
    ///
    /// Returns an error for another schema version or a target version that
    /// is not itself reviewed.
    pub fn parse(json: &str) -> Result<Self> {
        let list: Self = serde_json::from_str(json).context("decode NEAR compose allow-list")?;
        ensure!(
            list.schema_version == SCHEMA_VERSION,
            "NEAR compose allow-list schema {} is not {SCHEMA_VERSION}",
            list.schema_version
        );
        for (model, target) in &list.targets {
            ensure!(
                !target.serving.is_empty(),
                "{model} lists no serving service"
            );
            for (file, shas) in &target.versions {
                for sha in shas {
                    ensure!(
                        list.version(file, sha).is_some(),
                        "{model} version {file}@{sha} is not reviewed"
                    );
                }
            }
        }
        Ok(list)
    }

    /// Check a replica's action log for `model`, and return the version that
    /// last deployed each of its serving services.
    ///
    /// Every recorded action must be known and every deployed or staged
    /// version reviewed. For each serving service, the newest action that
    /// touches it must be a `compose_up` of a version reviewed for `model`.
    ///
    /// # Errors
    ///
    /// Returns an error naming the first action or service that fails.
    pub fn check(&self, actions: &[Value], model: &str) -> Result<BTreeSet<String>> {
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
        for service in &target.serving {
            let deciding = actions
                .iter()
                .rev()
                .find(|action| self.touches(action, service))
                .with_context(|| format!("no retained action deployed {service} for {model}"))?;
            let (Some(file), Some(sha)) = (deciding.file, deciding.sha) else {
                bail!(
                    "{service} was last {} without a reviewed version",
                    deciding.kind
                );
            };
            ensure!(
                deciding.kind == "compose_up"
                    && target
                        .versions
                        .get(file)
                        .is_some_and(|shas| shas.contains(sha)),
                "{service} was last {} by {file}@{sha}, not a version reviewed for {model}",
                deciding.kind
            );
            deployed.insert(format!("{file}@{sha}"));
        }
        Ok(deployed)
    }

    fn version(&self, file: &str, sha: &str) -> Option<&BTreeSet<String>> {
        self.reviewed.get(file)?.get(sha)
    }

    fn check_action(&self, action: &Action<'_>) -> Result<()> {
        match action.kind {
            "compose_up" | "compose_stage" => {
                let (Some(file), Some(sha)) = (action.file, action.sha) else {
                    bail!("compose-manager {} names no file version", action.kind);
                };
                let defined = self
                    .version(file, sha)
                    .with_context(|| format!("{} of unreviewed {file}@{sha}", action.kind))?;
                if let Some(services) = &action.services {
                    ensure!(
                        services.iter().all(|service| defined.contains(*service)),
                        "{} of {file}@{sha} names a service it does not define",
                        action.kind
                    );
                }
                Ok(())
            }
            "compose_down" | "docker_restart" => Ok(()),
            kind if INERT_ACTIONS.contains(&kind) => Ok(()),
            kind => bail!("compose-manager action {kind} is not understood"),
        }
    }

    /// Whether `action` may have started, stopped or replaced `service`.
    fn touches(&self, action: &Action<'_>, service: &str) -> bool {
        if action.kind != "compose_up" && action.kind != "compose_down" {
            return false;
        }
        if let Some(services) = &action.services {
            return services.contains(service);
        }
        let Some(file) = action.file else {
            return true;
        };
        match (action.kind, action.sha) {
            ("compose_up", Some(sha)) => self
                .version(file, sha)
                .is_none_or(|defined| defined.contains(service)),
            _ => self
                .reviewed
                .get(file)
                .is_none_or(|versions| versions.values().any(|defined| defined.contains(service))),
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test fixtures fail the test")]
mod tests {
    use super::*;
    use serde_json::json;

    const MODEL: &str = "Qwen/Qwen3.8-27B";

    fn list() -> Allowlist {
        Allowlist::parse(
            &json!({
                "schema_version": 1,
                "reviewed": {
                    "prod/pack.yaml": {
                        "a1": ["engine-qwen", "proxy-glm", "proxy-qwen"],
                        "b2": ["engine-qwen", "proxy-glm", "proxy-qwen"],
                        "c3": ["engine-qwen", "proxy-qwen"],
                    },
                    "prod/util.yaml": {"u1": ["certbot"]},
                },
                "targets": {
                    MODEL: {
                        "serving": ["engine-qwen", "proxy-qwen"],
                        "versions": {"prod/pack.yaml": ["a1", "b2"]},
                    },
                },
            })
            .to_string(),
        )
        .unwrap()
    }

    fn up(file: &str, sha: &str, services: Option<&[&str]>) -> Value {
        json!({"action": "compose_up", "file": file, "file_sha256": sha, "services": services})
    }

    fn down(file: &str, services: Option<&[&str]>) -> Value {
        json!({"action": "compose_down", "file": file, "services": services})
    }

    fn check(actions: &[Value]) -> Result<BTreeSet<String>> {
        list().check(actions, MODEL)
    }

    fn fails_with(actions: &[Value], expected: &str) {
        let error = check(actions).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }

    #[test]
    fn the_newest_deployment_of_each_serving_service_decides() {
        let actions = [
            up("prod/pack.yaml", "c3", None),
            up("prod/pack.yaml", "a1", Some(&["engine-qwen"])),
            up("prod/pack.yaml", "b2", Some(&["proxy-qwen"])),
            up("prod/util.yaml", "u1", Some(&["certbot"])),
        ];
        let deployed = check(&actions).unwrap();
        assert_eq!(
            deployed.into_iter().collect::<Vec<_>>(),
            ["prod/pack.yaml@a1", "prod/pack.yaml@b2"]
        );
    }

    #[test]
    fn a_reviewed_utility_deployment_afterwards_does_not_decide() {
        let actions = [
            up("prod/pack.yaml", "a1", None),
            up("prod/util.yaml", "u1", None),
            down("prod/util.yaml", None),
            json!({"action": "docker_restart", "container": "engine-qwen"}),
            json!({"action": "compose_manager_started", "container": "compose-manager"}),
        ];
        check(&actions).unwrap();
    }

    #[test]
    fn a_version_not_reviewed_for_the_model_fails() {
        fails_with(
            &[
                up("prod/pack.yaml", "a1", None),
                up("prod/pack.yaml", "c3", Some(&["proxy-qwen"])),
            ],
            "not a version reviewed",
        );
    }

    #[test]
    fn a_stopped_serving_service_fails() {
        fails_with(
            &[
                up("prod/pack.yaml", "a1", None),
                down("prod/pack.yaml", Some(&["engine-qwen"])),
            ],
            "last compose_down",
        );
        fails_with(
            &[
                up("prod/pack.yaml", "a1", None),
                down("prod/other.yaml", None),
            ],
            "last compose_down",
        );
    }

    #[test]
    fn a_serving_service_with_no_retained_deployment_fails() {
        fails_with(
            &[up("prod/pack.yaml", "a1", Some(&["proxy-qwen"]))],
            "no retained action deployed engine-qwen",
        );
    }

    #[test]
    fn unreviewed_or_unknown_actions_fail_anywhere_in_the_log() {
        let good = up("prod/pack.yaml", "a1", None);
        for (bad, expected) in [
            (up("prod/util.yaml", "u9", None), "unreviewed"),
            (
                json!({"action": "compose_stage", "file": "prod/new.yaml", "file_sha256": "n1"}),
                "unreviewed",
            ),
            (
                up("prod/util.yaml", "u1", Some(&["proxy-qwen"])),
                "does not define",
            ),
            (
                json!({"action": "docker_exec", "container": "proxy-qwen"}),
                "not understood",
            ),
            (
                json!({"action": "compose_up", "file": "prod/pack.yaml"}),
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
            .check(&[up("prod/pack.yaml", "a1", None)], "z-ai/glm-5.3-flash")
            .unwrap_err();
        assert!(format!("{error:#}").contains("no reviewed"), "{error:#}");
    }

    #[test]
    fn a_target_version_must_itself_be_reviewed() {
        let mut file: Value = serde_json::from_str(&json!({
            "schema_version": 1,
            "reviewed": {},
            "targets": {MODEL: {"serving": ["proxy-qwen"], "versions": {"prod/pack.yaml": ["a1"]}}},
        }).to_string())
        .unwrap();
        assert!(Allowlist::parse(&file.to_string()).is_err());
        file["schema_version"] = Value::from(2);
        assert!(Allowlist::parse(&file.to_string()).is_err());
    }

    #[test]
    fn the_compiled_allow_list_parses() {
        compiled().unwrap();
    }
}
