//! The weights a model CVM's compose serves under the target's model name.
//!
//! The served `app_compose` must hash to the measured compose hash. Its
//! docker compose must name the target's served model in exactly one service,
//! whose `command` passes it as `--served-model-name` and loads the pinned
//! base snapshot as `--model-path` and, for an adapter, the pinned adapter
//! snapshot as the `--lora-paths` entry of that name. Snapshots are Hugging
//! Face cache paths, which name the repository and commit.

use serde_norway::Value as Yaml;
use sha2::{Digest as _, Sha256};

use crate::phala_verify::{malformed, parse_json, rejected, PhalaError, Target};

const SERVED_MODEL_NAME: &str = "--served-model-name";
const MODEL_PATH: &str = "--model-path";
const LORA_PATHS: &str = "--lora-paths";

/// An adapter the engine serves as `<served model name>:<name>`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Adapter {
    pub(crate) name: &'static str,
    pub(crate) weights: Weights,
}

/// A Hugging Face repository at a commit.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Weights {
    repo: &'static str,
    revision: &'static str,
    subdirectory: Option<&'static str>,
}

impl Weights {
    pub(crate) const fn new(repo: &'static str, revision: &'static str) -> Self {
        Self {
            repo,
            revision,
            subdirectory: None,
        }
    }

    pub(crate) const fn in_subdirectory(self, subdirectory: &'static str) -> Self {
        Self {
            subdirectory: Some(subdirectory),
            ..self
        }
    }

    fn snapshot_path(&self) -> String {
        let mut path = format!(
            "/hub/models--{}/snapshots/{}",
            self.repo.replace('/', "--"),
            self.revision
        );
        if let Some(subdirectory) = self.subdirectory {
            path.push('/');
            path.push_str(subdirectory);
        }
        path
    }
}

/// Require `app_compose` to hash to `compose_hash` and to serve `target`'s
/// pinned weights.
///
/// # Errors
///
/// Rejects another compose, and any compose in which the served weights are
/// missing, ambiguous or not the pinned ones.
pub(crate) fn check_served_weights(
    app_compose: &str,
    compose_hash: &[u8; 32],
    target: &Target,
) -> Result<(), PhalaError> {
    if Sha256::digest(app_compose.as_bytes()).as_slice() != compose_hash {
        return Err(rejected(
            "served app_compose does not hash to the measured compose hash",
        ));
    }
    let services = services(app_compose)?;
    let served = target.served_model_name;
    let command = engine_command(&services, served)?;
    if flag_value(command, SERVED_MODEL_NAME)? != Some(served) {
        return Err(rejected(format_args!(
            "the service naming {served} does not serve it"
        )));
    }
    require_path(flag_value(command, MODEL_PATH)?, &target.base, MODEL_PATH)?;
    if let Some(adapter) = &target.adapter {
        let served = lora_path(command, adapter.name)?;
        require_path(served, &adapter.weights, LORA_PATHS)?;
    }
    Ok(())
}

/// Each service's `entrypoint` and `command` arguments, and whether the
/// `command` is a list.
struct Service {
    arguments: Vec<String>,
    command: Option<Vec<String>>,
}

fn services(app_compose: &str) -> Result<Vec<Service>, PhalaError> {
    let manifest: serde_json::Value = parse_json("app_compose", app_compose.as_bytes())?;
    if manifest["runner"] != "docker-compose" {
        return Err(rejected("app_compose runner is not docker-compose"));
    }
    let compose = manifest["docker_compose_file"]
        .as_str()
        .ok_or_else(|| malformed("app_compose has no docker_compose_file"))?;
    let document: Yaml = serde_norway::from_str(compose)
        .map_err(|error| malformed(format_args!("docker compose: {error}")))?;
    if document.get("include").is_some() {
        return Err(rejected("docker compose uses include"));
    }
    if has_merge_key(&document) {
        return Err(rejected("docker compose uses a merge key"));
    }
    let Some(Yaml::Mapping(services)) = document.get("services") else {
        return Err(malformed("docker compose has no services"));
    };
    services.values().map(service).collect()
}

fn service(definition: &Yaml) -> Result<Service, PhalaError> {
    if definition.get("extends").is_some() {
        return Err(rejected("docker compose service uses extends"));
    }
    let command = definition.get("command");
    let command_arguments = arguments(command)?;
    let mut all = arguments(definition.get("entrypoint"))?;
    all.extend_from_slice(&command_arguments);
    if all
        .iter()
        .any(|argument| argument.replace("$$", "").contains('$'))
    {
        return Err(rejected("docker compose interpolates a service argument"));
    }
    let command = if let Some(Yaml::Sequence(_)) = command {
        Some(command_arguments)
    } else {
        None
    };
    Ok(Service {
        arguments: all,
        command,
    })
}

fn arguments(value: Option<&Yaml>) -> Result<Vec<String>, PhalaError> {
    match value {
        None | Some(Yaml::Null) => Ok(Vec::new()),
        Some(Yaml::Sequence(items)) => items.iter().map(scalar).collect(),
        Some(scalar_value) => Ok(vec![scalar(scalar_value)?]),
    }
}

fn scalar(value: &Yaml) -> Result<String, PhalaError> {
    match value {
        Yaml::String(text) => Ok(text.clone()),
        Yaml::Number(number) => Ok(number.to_string()),
        Yaml::Bool(flag) => Ok(flag.to_string()),
        _ => Err(malformed("docker compose argument is not a scalar")),
    }
}

fn has_merge_key(value: &Yaml) -> bool {
    match value {
        Yaml::Mapping(map) => map
            .iter()
            .any(|(key, value)| key.as_str() == Some("<<") || has_merge_key(value)),
        Yaml::Sequence(items) => items.iter().any(has_merge_key),
        Yaml::Tagged(tagged) => has_merge_key(&tagged.value),
        _ => false,
    }
}

/// The `command` of the one service whose arguments name `served`.
fn engine_command<'a>(services: &'a [Service], served: &str) -> Result<&'a [String], PhalaError> {
    let mut naming = services.iter().filter(|service| {
        service
            .arguments
            .iter()
            .any(|argument| names(argument, served))
    });
    let (Some(engine), None) = (naming.next(), naming.next()) else {
        return Err(rejected(format_args!(
            "docker compose must name {served} in exactly one service"
        )));
    };
    engine.command.as_deref().ok_or_else(|| {
        rejected(format_args!(
            "the service naming {served} has no command list"
        ))
    })
}

/// Whether `argument` holds `served` as a whole model name: split on every
/// character a model id does not use, `:` included.
fn names(argument: &str, served: &str) -> bool {
    argument
        .split(|c: char| !(c.is_ascii_alphanumeric() || "._/-".contains(c)))
        .any(|token| token == served)
}

/// Whether `argument` could set `flag`: the flag itself, an `=` form, or an
/// abbreviation the engine's argument parser accepts.
fn could_set(argument: &str, flag: &str) -> bool {
    let name = argument.split('=').next().unwrap_or(argument);
    name.len() > 2 && name.starts_with("--") && flag.starts_with(name)
}

/// The index of the one argument setting `flag`, which must be the bare flag.
fn flag_index(command: &[String], flag: &str) -> Result<Option<usize>, PhalaError> {
    let mut setting = command
        .iter()
        .enumerate()
        .filter(|(_, argument)| could_set(argument, flag));
    match (setting.next(), setting.next()) {
        (None, _) => Ok(None),
        (Some((index, argument)), None) if argument == flag => Ok(Some(index)),
        _ => Err(rejected(format_args!("{flag} is set ambiguously"))),
    }
}

fn flag_value<'a>(command: &'a [String], flag: &str) -> Result<Option<&'a str>, PhalaError> {
    Ok(flag_index(command, flag)?
        .and_then(|index| command.get(index + 1))
        .map(String::as_str))
}

/// The path of the one `--lora-paths` entry named `name`.
fn lora_path<'a>(command: &'a [String], name: &str) -> Result<Option<&'a str>, PhalaError> {
    let Some(index) = flag_index(command, LORA_PATHS)? else {
        return Ok(None);
    };
    let prefix = format!("{name}=");
    let mut entries = command[index + 1..]
        .iter()
        .take_while(|argument| !argument.starts_with("--"))
        .filter_map(|argument| argument.strip_prefix(&prefix));
    match (entries.next(), entries.next()) {
        (entry, None) => Ok(entry),
        _ => Err(rejected(format_args!("{LORA_PATHS} names {name} twice"))),
    }
}

fn require_path(served: Option<&str>, pinned: &Weights, flag: &str) -> Result<(), PhalaError> {
    let expected = pinned.snapshot_path();
    match served {
        Some(path) if path == expected => Ok(()),
        Some(path) => Err(rejected(format_args!(
            "{flag} {path} is not {}@{}",
            pinned.repo, pinned.revision
        ))),
        None => Err(rejected(format_args!("no {flag} for {}", pinned.repo))),
    }
}
