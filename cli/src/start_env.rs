//! The miner image's start gate.
//!
//! The container's entrypoint runs `gmcli start-env -- <start.sh>` before
//! anything else reads its environment. [`check_start_env`] checks every
//! compose-declared variable against its row in
//! [`ENV_VALUE_RULES`](crate::env_rules::ENV_VALUE_RULES), the same
//! table `gmcli deploy` checks before it writes the env file, and refuses to
//! start when one is outside it. The entrypoint then runs with only those
//! variables and the image's own [`RUNTIME_ENV`]; every other variable is
//! dropped, so nothing the miner does not read reaches bash, Envoy or the
//! verifiers.
//!
//! An empty value means "not configured", as it does in `start.sh`, and is
//! accepted for every variable.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};

use anyhow::{bail, Result};

use crate::compose_hash::CANONICAL_ALLOWED_ENVS;
use crate::env_rules::env_value_to_write;

/// The network the compose file renders as a literal; not an operator value,
/// but checked here because `start.sh` and the Bedrock adapter branch on it.
const NETWORK_ENV: &str = "GM_NETWORK";
const NETWORKS: [&str; 2] = ["mainnet", "testnet"];

/// Variables the image or its start path sets for itself. None of them is in
/// the compose file's `allowed_envs`, so the operator cannot set them; they
/// pass through unchecked.
pub const RUNTIME_ENV: [&str; 8] = [
    "PATH",
    "HOME",
    "HOSTNAME",
    "GM_IMAGE_VERSION",
    "GMCLI_BIN",
    "GM_ENVOY_TEMPLATE_DIR",
    "GM_RENDERED_CONFIG",
    "GM_START_RENDER_ONLY",
];

/// The longest dropped name echoed in the start log.
const LOGGED_NAME_MAX: usize = 64;

/// The environment the entrypoint runs with.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StartEnv {
    /// Checked compose variables and [`RUNTIME_ENV`] entries, in input order.
    pub kept: Vec<(OsString, OsString)>,
    /// Every other variable's name, escaped for the log and sorted.
    pub dropped: Vec<String>,
}

/// Check `vars` and split them into what the entrypoint keeps and drops.
///
/// # Errors
/// Returns one error listing every compose variable whose value is not
/// UTF-8, falls outside its rule, or appears more than once, and a
/// `GM_NETWORK` other than `mainnet` or `testnet`. Messages name the
/// variable and never quote its value.
pub fn check_start_env(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Result<StartEnv> {
    let mut start_env = StartEnv::default();
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for (name, value) in vars {
        let Some(known) = name
            .to_str()
            .filter(|name| is_checked(name) || is_runtime(name))
        else {
            start_env.dropped.push(loggable_name(&name));
            continue;
        };
        if !seen.insert(known.to_owned()) {
            problems.push(format!("{known} is set more than once"));
            continue;
        }
        if is_checked(known) {
            if let Err(problem) = check_value(known, &value) {
                problems.push(problem);
                continue;
            }
        }
        start_env.kept.push((name, value));
    }
    if !problems.is_empty() {
        bail!(
            "refusing to start: {}; fix the worker's environment and redeploy",
            problems.join("; ")
        );
    }
    start_env.dropped.sort();
    Ok(start_env)
}

fn is_checked(name: &str) -> bool {
    name == NETWORK_ENV || CANONICAL_ALLOWED_ENVS.contains(&name)
}

fn is_runtime(name: &str) -> bool {
    RUNTIME_ENV.contains(&name)
}

fn check_value(name: &str, value: &OsStr) -> std::result::Result<(), String> {
    let Some(value) = value.to_str() else {
        return Err(format!("{name} is not valid UTF-8"));
    };
    if name == NETWORK_ENV {
        if NETWORKS.contains(&value) {
            return Ok(());
        }
        return Err(format!("{name} must be mainnet or testnet"));
    }
    if value.is_empty() {
        return Ok(());
    }
    match env_value_to_write(name, value) {
        Ok(written) if written == value => Ok(()),
        Ok(_) => Err(format!("{name} has spaces next to ';'; remove them")),
        Err(error) => Err(error.to_string()),
    }
}

fn loggable_name(name: &OsStr) -> String {
    let escaped = format!("{:?}", name.to_string_lossy());
    if escaped.chars().count() <= LOGGED_NAME_MAX {
        return escaped;
    }
    let mut cut: String = escaped.chars().take(LOGGED_NAME_MAX).collect();
    cut.push('…');
    cut
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test assertions intentionally panic on unexpected values"
)]
mod tests {
    use std::os::unix::ffi::OsStrExt as _;

    use super::*;
    use crate::env_rules::ENV_VALUE_RULES;

    const SECRET: &str = "test-node-secret-0001";

    fn vars(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect()
    }

    fn baseline() -> Vec<(OsString, OsString)> {
        vars(&[
            ("PATH", "/usr/bin:/bin"),
            ("GM_NETWORK", "mainnet"),
            ("GM_NODE_SECRET", SECRET),
            ("OPENAI_API_KEY", "sk-one;sk-two"),
        ])
    }

    /// The baseline with each of `replace` set to its value, replacing any
    /// baseline entry of that name so a refusal comes from the value alone.
    fn refusal(replace: &[(&str, &str)]) -> String {
        let mut env = baseline();
        env.retain(|(name, _)| replace.iter().all(|(replaced, _)| name != replaced));
        env.extend(vars(replace));
        check_start_env(env).expect_err("refused").to_string()
    }

    #[test]
    fn a_valid_environment_is_kept_in_order() {
        let checked = check_start_env(baseline()).expect("valid");
        assert_eq!(checked.kept, baseline());
        assert_eq!(checked.dropped, Vec::<String>::new());
    }

    #[test]
    fn every_compose_variable_has_a_value_rule() {
        for name in CANONICAL_ALLOWED_ENVS {
            assert!(
                ENV_VALUE_RULES.iter().any(|rule| rule.name == name),
                "{name} has no row in ENV_VALUE_RULES"
            );
        }
    }

    #[test]
    fn empty_values_mean_unset_for_every_compose_variable() {
        for name in CANONICAL_ALLOWED_ENVS {
            let mut env = baseline();
            env.retain(|(existing, _)| existing != name);
            env.push((OsString::from(name), OsString::new()));
            assert!(check_start_env(env).is_ok(), "{name}");
        }
    }

    #[test]
    fn a_value_outside_its_rule_is_refused_by_name_without_echoing_it() {
        for name in CANONICAL_ALLOWED_ENVS {
            let error = refusal(&[(name, "x$(touch /tmp/canary)")]);
            assert!(error.contains(name), "{name}: {error}");
            assert!(!error.contains("canary"), "{name}: {error}");
            assert!(!error.contains("more than once"), "{name}: {error}");
        }
    }

    /// The defect IMG-10 named: a control character in a provider key used
    /// to start cleanly and fail every request.
    #[test]
    fn control_characters_in_keys_are_refused() {
        for value in [
            "dkey\r\nX-Injected: yes",
            "dkey\u{1}",
            "dkey\u{7f}",
            "dkey\u{1b}[31m",
        ] {
            let error = refusal(&[("DEEPINFRA_API_KEY", value)]);
            assert!(error.contains("DEEPINFRA_API_KEY"), "{error}");
        }
    }

    #[test]
    fn every_problem_is_reported_at_once() {
        let error = refusal(&[("GOOGLE_API_KEY", "a b"), ("AZURE_RESOURCE_GROUP", "rg'x")]);
        assert!(error.contains("GOOGLE_API_KEY"), "{error}");
        assert!(error.contains("AZURE_RESOURCE_GROUP"), "{error}");
    }

    /// `gmcli deploy` writes key lists without spaces around `;`; the start
    /// gate checks the value exactly as given.
    #[test]
    fn a_key_list_is_checked_exactly_as_given() {
        let error = refusal(&[("GOOGLE_API_KEY", "g-one; g-two")]);
        assert!(
            error.contains("GOOGLE_API_KEY has spaces next to ';'"),
            "{error}"
        );
    }

    /// Everything `gmcli deploy` writes into the env file passes the gate
    /// unchanged, including a saved key list with spaces around `;`.
    #[test]
    fn the_deploy_env_file_passes_the_start_gate() {
        let guid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let keys = crate::config::ProviderKeys {
            anthropic: Some("sk-ant-api03-AbC_dEf-123".to_owned()),
            anthropic_upstream: Some("foundry".to_owned()),
            bedrock_region: Some("us-east-1".to_owned()),
            bedrock_api_key: Some("ABSKQmVkcm9jaw+/AbC==".to_owned()),
            bedrock_runtime_access_key_id: Some("AKIAIOSFODNN7EXAMPLE".to_owned()),
            bedrock_runtime_secret_access_key: Some(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            ),
            azure_foundry_endpoint: Some("https://acct.services.ai.azure.com/".to_owned()),
            azure_foundry_api_key: Some("foundrykey0123".to_owned()),
            azure_foundry_tenant_id: Some("contoso.onmicrosoft.com".to_owned()),
            azure_foundry_subscription_id: Some(guid.to_owned()),
            azure_foundry_resource_group: Some("rg_gm.miner-(east)".to_owned()),
            azure_foundry_client_id: Some(guid.to_owned()),
            azure_foundry_client_secret: Some("Abc8Q~dEf.gHi_jKl-mNo".to_owned()),
            openai: Some("sk-one; sk-two ;sk-three".to_owned()),
            openai_upstream: Some("azure".to_owned()),
            azure_openai_endpoint: Some("https://acct.openai.azure.com/".to_owned()),
            azure_openai_api_key: Some("azurekey0123".to_owned()),
            azure_tenant_id: Some(guid.to_owned()),
            azure_subscription_id: Some(guid.to_owned()),
            azure_resource_group: Some("rg".to_owned()),
            azure_client_id: Some(guid.to_owned()),
            azure_client_secret: Some("Abc8Q~dEf".to_owned()),
            google: Some("AIzaSyA-0123456789_abcdefghijklmnopq".to_owned()),
            chutes: Some("cpk_0123abcd.4567efgh.ijkl".to_owned()),
            zai: Some("0123abcd.EfGh4567".to_owned()),
            ..crate::config::ProviderKeys::default()
        };
        let file = crate::deploy::render_env_file(&keys, SECRET, None).expect("deploy env file");
        let mut env = vars(&[("PATH", "/usr/bin"), ("GM_NETWORK", "testnet")]);
        for line in file.lines() {
            let (name, value) = line.split_once('=').expect("NAME=value line");
            env.push((OsString::from(name), OsString::from(value)));
        }
        assert!(
            file.contains("OPENAI_API_KEY=sk-one;sk-two;sk-three\n"),
            "{file}"
        );
        let checked = check_start_env(env.clone()).expect("the deploy env file passes");
        assert_eq!(checked.kept, env);
    }

    #[test]
    fn non_utf8_values_are_refused() {
        let mut env = baseline();
        env.push((
            OsString::from("ZAI_API_KEY"),
            OsStr::from_bytes(b"key\xff").to_owned(),
        ));
        let error = check_start_env(env).expect_err("refused").to_string();
        assert!(error.contains("ZAI_API_KEY is not valid UTF-8"), "{error}");
    }

    #[test]
    fn the_network_must_be_mainnet_or_testnet() {
        for value in ["", "Mainnet", "mainnet ", "devnet", "testnet\n"] {
            let mut env = baseline();
            env.retain(|(name, _)| name != NETWORK_ENV);
            env.push((OsString::from(NETWORK_ENV), OsString::from(value)));
            let error = check_start_env(env).expect_err("refused").to_string();
            assert!(
                error.contains("GM_NETWORK must be mainnet or testnet"),
                "{value:?}"
            );
        }
        let mut env = baseline();
        env.retain(|(name, _)| name != NETWORK_ENV);
        env.push((OsString::from(NETWORK_ENV), OsString::from("testnet")));
        assert!(check_start_env(env).is_ok());
    }

    #[test]
    fn a_short_node_secret_is_refused() {
        let mut env = baseline();
        env.retain(|(name, _)| name != "GM_NODE_SECRET");
        env.extend(vars(&[("GM_NODE_SECRET", "short")]));
        let error = check_start_env(env).expect_err("refused").to_string();
        assert!(error.contains("GM_NODE_SECRET"), "{error}");
    }

    #[test]
    fn a_repeated_variable_is_refused() {
        for (name, value) in [("OPENAI_API_KEY", "sk-three"), ("PATH", "/tmp")] {
            let mut env = baseline();
            env.extend(vars(&[(name, value)]));
            let error = check_start_env(env).expect_err("refused").to_string();
            assert!(
                error.contains(&format!("{name} is set more than once")),
                "{error}"
            );
            assert!(!error.contains("character"), "{error}");
        }
    }

    #[test]
    fn runtime_variables_pass_through_unchecked() {
        let mut env = baseline();
        env.extend(vars(&[
            ("GM_RENDERED_CONFIG", "/tmp/a b"),
            ("HOME", "/home/envoy"),
        ]));
        let checked = check_start_env(env.clone()).expect("valid");
        assert_eq!(checked.kept, env);
    }

    #[test]
    fn everything_else_is_dropped_and_named_escaped() {
        let mut env = baseline();
        env.extend(vars(&[
            ("LD_PRELOAD", "/tmp/x.so"),
            ("BASH_FUNC_gmcli%%", "() { touch /tmp/canary; }"),
            ("HTTPS_PROXY", "http://127.0.0.1:1"),
            ("GM_AZURE_VERIFY_INTERVAL_SECS", "999999"),
            ("GM_ANTHROPIC_SLOT_IDS", "AAAA"),
            ("openai_api_key", "lowercase lookalike"),
            ("EVIL\nNAME", "x"),
        ]));
        env.push((
            OsStr::from_bytes(b"BAD\xffNAME").to_owned(),
            OsString::from("x"),
        ));
        let checked = check_start_env(env).expect("valid");
        assert_eq!(checked.kept, baseline());
        assert_eq!(
            checked.dropped,
            [
                "\"BAD\u{fffd}NAME\"",
                "\"BASH_FUNC_gmcli%%\"",
                "\"EVIL\\nNAME\"",
                "\"GM_ANTHROPIC_SLOT_IDS\"",
                "\"GM_AZURE_VERIFY_INTERVAL_SECS\"",
                "\"HTTPS_PROXY\"",
                "\"LD_PRELOAD\"",
                "\"openai_api_key\"",
            ]
        );
    }

    #[test]
    fn long_dropped_names_are_cut_for_the_log() {
        let mut env = baseline();
        env.extend(vars(&[(&"N".repeat(10_000), "x")]));
        let checked = check_start_env(env).expect("valid");
        assert_eq!(checked.dropped.len(), 1);
        assert_eq!(checked.dropped[0].chars().count(), LOGGED_NAME_MAX + 1);
    }
}
