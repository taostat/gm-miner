//! Env-file and `docker-compose.yaml` rendering for `gmcli deploy`.

use anyhow::{bail, Context, Result};

use crate::config::ProviderKeys;
use crate::deploy::registry_auth::RegistryCredentials;
use crate::env_rules::{check_env_value, env_value_to_write};

/// The compose template, bundled at compile time from
/// `dstack/docker-compose.yaml` relative to the workspace root.
pub const COMPOSE_TEMPLATE: &str = include_str!("../../../dstack/docker-compose.yaml");

/// The corrected Phala Cloud pre-launch script, bundled at compile time
/// from `dstack/prelaunch.sh`.
///
/// Phala Cloud auto-injects a pre-launch script (v0.0.14) whose GHCR
/// pull-verification block mis-parses digest-pinned image refs and aborts
/// the boot with a 404. `gmcli deploy` always pins images by digest, so
/// it always passes this corrected, digest-aware script via
/// `phala deploy --pre-launch-script`.
pub const PRELAUNCH_SCRIPT: &str = include_str!("../../../dstack/prelaunch.sh");

const GM_NETWORK_PLACEHOLDER: &str = "__GM_NETWORK__";

/// Render the `phala deploy` env file body from the provider keys, node
/// secret, and (optional) private-registry pull credentials.
///
/// Every provider key NAME is written on its own line unconditionally — a
/// configured key gets `NAME=<value>`, an unset key gets a bare `NAME=`
/// (empty value). The `phala` CLI derives the CVM's measured `allowed_envs`
/// from the `.env` line keys, keeping any key whose line is non-blank
/// regardless of its value, so emitting every name fixes `allowed_envs` to
/// the canonical set ([`compose_hash::CANONICAL_ALLOWED_ENVS`]) and makes
/// every miner produce the same `compose_hash` no matter which providers
/// they configured. An empty value is harmless: that upstream just returns
/// 401, the registry capability probe excludes it, and no pool forms. The
/// name order matches `CANONICAL_ALLOWED_ENVS`.
///
/// Each value is first checked against its row in
/// [`env_values::ENV_VALUE_RULES`](crate::env_rules::ENV_VALUE_RULES).
///
/// The filesystem write is kept separate so the exact env-file contents can
/// be asserted in tests without touching disk.
///
/// # Errors
/// Returns an error naming the variable when a value is outside its rule.
pub fn render_env_file(
    env_vars: &ProviderKeys,
    node_secret: &str,
    registry_creds: Option<&RegistryCredentials>,
) -> Result<String> {
    let mut entries = provider_envs(env_vars);
    entries.push(("GM_NODE_SECRET", Some(node_secret)));

    // Private-registry pull credentials, consumed by the CVM's pre-launch
    // script (`docker login` before pulling the private miner image).
    if let Some(creds) = registry_creds {
        entries.push(("DSTACK_DOCKER_REGISTRY", Some(&creds.registry)));
        entries.push(("DSTACK_DOCKER_USERNAME", Some(&creds.username)));
        entries.push(("DSTACK_DOCKER_PASSWORD", Some(&creds.password)));
    }

    let mut lines = String::new();
    for (name, value) in entries {
        let value = env_value_to_write(name, value.unwrap_or(""))?;
        lines.push_str(name);
        lines.push('=');
        lines.push_str(&value);
        lines.push('\n');
    }
    Ok(lines)
}

/// Check every configured provider value against its row in
/// [`crate::env_rules::ENV_VALUE_RULES`], so a deploy refuses a bad value
/// before building or creating anything.
///
/// # Errors
/// Returns an error naming the first variable whose value is outside its
/// rule.
pub fn check_provider_env_values(env_vars: &ProviderKeys) -> Result<()> {
    for (name, value) in provider_envs(env_vars) {
        check_env_value(name, value.unwrap_or(""))?;
    }
    Ok(())
}

fn provider_envs(env_vars: &ProviderKeys) -> Vec<(&'static str, Option<&str>)> {
    vec![
        ("ANTHROPIC_API_KEY", env_vars.anthropic.as_deref()),
        ("ANTHROPIC_UPSTREAM", env_vars.anthropic_upstream.as_deref()),
        ("BEDROCK_REGION", env_vars.bedrock_region.as_deref()),
        ("BEDROCK_API_KEY", env_vars.bedrock_api_key.as_deref()),
        (
            "BEDROCK_RUNTIME_ACCESS_KEY_ID",
            env_vars.bedrock_runtime_access_key_id.as_deref(),
        ),
        (
            "BEDROCK_RUNTIME_SECRET_ACCESS_KEY",
            env_vars.bedrock_runtime_secret_access_key.as_deref(),
        ),
        (
            "AZURE_FOUNDRY_ENDPOINT",
            env_vars.azure_foundry_endpoint.as_deref(),
        ),
        (
            "AZURE_FOUNDRY_API_KEY",
            env_vars.azure_foundry_api_key.as_deref(),
        ),
        (
            "AZURE_FOUNDRY_TENANT_ID",
            env_vars.azure_foundry_tenant_id.as_deref(),
        ),
        (
            "AZURE_FOUNDRY_SUBSCRIPTION_ID",
            env_vars.azure_foundry_subscription_id.as_deref(),
        ),
        (
            "AZURE_FOUNDRY_RESOURCE_GROUP",
            env_vars.azure_foundry_resource_group.as_deref(),
        ),
        (
            "AZURE_FOUNDRY_CLIENT_ID",
            env_vars.azure_foundry_client_id.as_deref(),
        ),
        (
            "AZURE_FOUNDRY_CLIENT_SECRET",
            env_vars.azure_foundry_client_secret.as_deref(),
        ),
        ("OPENAI_API_KEY", env_vars.openai.as_deref()),
        ("OPENAI_UPSTREAM", env_vars.openai_upstream.as_deref()),
        (
            "AZURE_OPENAI_ENDPOINT",
            env_vars.azure_openai_endpoint.as_deref(),
        ),
        (
            "AZURE_OPENAI_API_KEY",
            env_vars.azure_openai_api_key.as_deref(),
        ),
        ("AZURE_TENANT_ID", env_vars.azure_tenant_id.as_deref()),
        (
            "AZURE_SUBSCRIPTION_ID",
            env_vars.azure_subscription_id.as_deref(),
        ),
        (
            "AZURE_RESOURCE_GROUP",
            env_vars.azure_resource_group.as_deref(),
        ),
        ("AZURE_CLIENT_ID", env_vars.azure_client_id.as_deref()),
        (
            "AZURE_CLIENT_SECRET",
            env_vars.azure_client_secret.as_deref(),
        ),
        ("GOOGLE_API_KEY", env_vars.google.as_deref()),
        ("CHUTES_API_KEY", env_vars.chutes.as_deref()),
        ("ZAI_API_KEY", env_vars.zai.as_deref()),
        ("MOONSHOT_API_KEY", env_vars.moonshot.as_deref()),
        ("DEEPINFRA_API_KEY", env_vars.deepinfra.as_deref()),
        ("KUBETEE_API_KEY", env_vars.kubetee.as_deref()),
        ("ENGY_API_KEY", env_vars.engy.as_deref()),
        ("MOONMATH_API_KEY", env_vars.moonmath.as_deref()),
        ("NEAR_API_KEY", env_vars.near.as_deref()),
    ]
}

/// Write the provider keys + node secret + registry credentials to
/// `env_path` at mode 0600.
///
/// The contents go to a fresh, randomly named temp file beside `env_path`,
/// created exclusively at mode 0600, which is then renamed into place. No
/// file holding them ever exists with broader permissions, and a file or
/// link already in the directory is never opened.
pub(crate) fn write_env_file(
    env_path: &std::path::Path,
    env_vars: &ProviderKeys,
    node_secret: &str,
    registry_creds: Option<&RegistryCredentials>,
) -> Result<()> {
    use std::io::Write as _;

    let lines = render_env_file(env_vars, node_secret, registry_creds)?;

    let parent = env_path
        .parent()
        .context("env file path has no parent directory")?;
    let mut file = tempfile::Builder::new()
        .prefix(".env.")
        .tempfile_in(parent)
        .with_context(|| format!("create a temp env file in {}", parent.display()))?;
    file.write_all(lines.as_bytes())
        .with_context(|| format!("write {}", file.path().display()))?;
    file.persist(env_path)
        .with_context(|| format!("rename temp env file to {}", env_path.display()))?;
    Ok(())
}

/// Render the compose template, substituting `${GM_IMAGE_REF...}` with
/// the supplied pinned image reference and `__GM_NETWORK__` with the
/// active network name.
///
/// # Errors
/// Returns an error if either placeholder is missing.
pub fn render_compose(template: &str, pinned_image_ref: &str, network: &str) -> Result<String> {
    // Replace the shell-variable placeholder pattern ${GM_IMAGE_REF...}
    // with the digest-pinned ref. We do a simple prefix match: anything
    // that starts with `${GM_IMAGE_REF` and ends at the next `}`.
    let with_image = replace_image_ref_placeholder(template, pinned_image_ref);
    if with_image == template {
        bail!(
            "compose template does not contain a GM_IMAGE_REF placeholder; \
             expected something like ${{GM_IMAGE_REF:?...}} in dstack/docker-compose.yaml"
        );
    }
    if !with_image.contains(GM_NETWORK_PLACEHOLDER) {
        bail!(
            "compose template does not contain a {GM_NETWORK_PLACEHOLDER} placeholder; \
             expected GM_NETWORK={GM_NETWORK_PLACEHOLDER} in dstack/docker-compose.yaml"
        );
    }
    Ok(with_image.replace(GM_NETWORK_PLACEHOLDER, network))
}

/// Replace every `${GM_IMAGE_REF...}` shell-variable expression in `text`
/// with `replacement`.
fn replace_image_ref_placeholder(text: &str, replacement: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut remaining = text;
    let prefix = "${GM_IMAGE_REF";

    loop {
        match remaining.find(prefix) {
            None => {
                result.push_str(remaining);
                break;
            }
            Some(start) => {
                result.push_str(&remaining[..start]);
                let after_prefix = &remaining[start + prefix.len()..];
                match after_prefix.find('}') {
                    None => {
                        // Unterminated placeholder — leave it as-is.
                        result.push_str(&remaining[start..]);
                        break;
                    }
                    Some(end_offset) => {
                        result.push_str(replacement);
                        remaining = &after_prefix[end_offset + 1..];
                    }
                }
            }
        }
    }

    result
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test assertions intentionally panic on unexpected values"
)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_replaced_once() {
        let template = "image: ${GM_IMAGE_REF:?GM_IMAGE_REF must be set}\n  \
                        env: GM_NETWORK=__GM_NETWORK__\n  ports:\n";
        let rendered = render_compose(template, "ghcr.io/o/app@sha256:abc123", "testnet")
            .expect("should render");
        assert!(rendered.contains("ghcr.io/o/app@sha256:abc123"));
        assert!(!rendered.contains("GM_IMAGE_REF"));
    }

    #[test]
    fn placeholder_missing_returns_error() {
        let template = "image: my-image\n";
        assert!(render_compose(template, "anything", "testnet").is_err());
    }

    /// The active network must appear as a rendered literal so it is
    /// part of the attestation-measured `compose_hash`.
    #[test]
    fn network_placeholder_replaced() {
        let template = "image: ${GM_IMAGE_REF:?}\n  env:\n    - GM_NETWORK=__GM_NETWORK__\n";
        let rendered =
            render_compose(template, "anything", "testnet").expect("should render testnet");
        assert!(rendered.contains("GM_NETWORK=testnet"));
        assert!(!rendered.contains("__GM_NETWORK__"));

        let rendered =
            render_compose(template, "anything", "mainnet").expect("should render mainnet");
        assert!(rendered.contains("GM_NETWORK=mainnet"));
    }

    /// A template missing the network placeholder is a compose-file bug —
    /// surface it as a clear error rather than silently rendering an
    /// image without the network selector.
    #[test]
    fn network_placeholder_missing_returns_error() {
        let template = "image: ${GM_IMAGE_REF:?}\n";
        assert!(render_compose(template, "anything", "testnet").is_err());
    }

    /// The bundled compose template must carry both placeholders so a
    /// real deploy renders correctly.
    #[test]
    fn bundled_compose_template_renders() {
        let rendered = render_compose(COMPOSE_TEMPLATE, "ghcr.io/o/m@sha256:deadbeef", "testnet")
            .expect("bundled compose template must render");
        assert!(rendered.contains("ghcr.io/o/m@sha256:deadbeef"));
        assert!(rendered.contains("GM_NETWORK=testnet"));
        assert!(!rendered.contains("__GM_NETWORK__"));
        assert!(
            !rendered.contains("GM_BENCHMARK_UPSTREAM_URL"),
            "GM_BENCHMARK_UPSTREAM_URL must no longer appear in the compose"
        );
    }

    // ── env-file rendering ────────────────────────────────────────────────────

    /// Configured keys carry their value; unset keys are still emitted as
    /// bare `NAME=` lines. The `phala` CLI reads every non-blank line's key
    /// into the CVM's measured `allowed_envs`, so writing every provider
    /// names unconditionally fixes the canonical set regardless of which
    /// keys the miner set — the invariant that makes every miner produce the
    /// same `compose_hash`.
    #[test]
    fn render_env_file_writes_node_secret_and_keys() {
        let keys = ProviderKeys {
            anthropic: Some("sk-ant".to_owned()),
            openai: None,
            google: None,
            chutes: Some("cpk-chutes".to_owned()),
            zai: Some("zai-key".to_owned()),
            ..ProviderKeys::default()
        };
        let body = render_env_file(&keys, "node-secret-xyz-0001", None).expect("render");
        assert!(body.contains("ANTHROPIC_API_KEY=sk-ant\n"));
        assert!(body.contains("CHUTES_API_KEY=cpk-chutes\n"));
        assert!(body.contains("ZAI_API_KEY=zai-key\n"));
        assert!(body.contains("GM_NODE_SECRET=node-secret-xyz-0001\n"));
        // Unset keys are emitted as empty-value lines so their names still
        // land in the CVM's measured allowed_envs.
        assert!(body.contains("OPENAI_API_KEY=\n"));
        assert!(body.contains("GOOGLE_API_KEY=\n"));
        assert!(
            !body.contains("DSTACK_DOCKER_"),
            "no registry creds must be written when none are supplied"
        );
        assert!(
            !body.contains("GM_BENCHMARK_UPSTREAM_URL"),
            "GM_BENCHMARK_UPSTREAM_URL must no longer be written to the env file"
        );
    }

    #[test]
    fn render_env_file_writes_bedrock_runtime_credentials() {
        let keys = ProviderKeys {
            bedrock_runtime_access_key_id: Some("AKIAIOSFODNN7EXAMPLE".to_owned()),
            bedrock_runtime_secret_access_key: Some("wJalrXUtnFEMI/K7MDENG+bPxRfiCY".to_owned()),
            ..ProviderKeys::default()
        };
        let body = render_env_file(&keys, "node-secret-xyz-0001", None).expect("render");
        assert!(body.contains("\nBEDROCK_RUNTIME_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"));
        assert!(
            body.contains("\nBEDROCK_RUNTIME_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG+bPxRfiCY\n")
        );
    }

    #[test]
    fn render_env_file_preserves_semicolon_multikey_values() {
        let keys = ProviderKeys {
            anthropic: Some("sk-ant-a; sk-ant-b".to_owned()),
            openai: Some("sk-a;sk-b".to_owned()),
            ..ProviderKeys::default()
        };
        let body = render_env_file(&keys, "node-secret-0001", None).expect("render");
        assert!(body.contains("ANTHROPIC_API_KEY=sk-ant-a;sk-ant-b\n"));
        assert!(body.contains("OPENAI_API_KEY=sk-a;sk-b\n"));
        assert!(!body.contains("GM_ANTHROPIC_KEY_SLOT_"));
    }

    /// Every canonical provider key NAME is present on its own line — in the
    /// `CANONICAL_ALLOWED_ENVS` order — even when the miner configured only
    /// one provider. This is the env-file half of the static-`allowed_envs`
    /// invariant: the `phala` CLI maps these line keys into the measured
    /// `allowed_envs`, so the set is identical for every miner.
    #[test]
    fn render_env_file_always_emits_every_provider_name() {
        let keys = ProviderKeys {
            anthropic: None,
            openai: None,
            google: None,
            chutes: Some("cpk-only".to_owned()),
            ..ProviderKeys::default()
        };
        let body = render_env_file(&keys, "node-secret-0001", None).expect("render");
        let names: Vec<&str> = body
            .lines()
            .filter_map(|l| l.split('=').next())
            .filter(|n| !n.is_empty())
            .collect();
        assert_eq!(
            names,
            vec![
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_UPSTREAM",
                "BEDROCK_REGION",
                "BEDROCK_API_KEY",
                "BEDROCK_RUNTIME_ACCESS_KEY_ID",
                "BEDROCK_RUNTIME_SECRET_ACCESS_KEY",
                "AZURE_FOUNDRY_ENDPOINT",
                "AZURE_FOUNDRY_API_KEY",
                "AZURE_FOUNDRY_TENANT_ID",
                "AZURE_FOUNDRY_SUBSCRIPTION_ID",
                "AZURE_FOUNDRY_RESOURCE_GROUP",
                "AZURE_FOUNDRY_CLIENT_ID",
                "AZURE_FOUNDRY_CLIENT_SECRET",
                "OPENAI_API_KEY",
                "OPENAI_UPSTREAM",
                "AZURE_OPENAI_ENDPOINT",
                "AZURE_OPENAI_API_KEY",
                "AZURE_TENANT_ID",
                "AZURE_SUBSCRIPTION_ID",
                "AZURE_RESOURCE_GROUP",
                "AZURE_CLIENT_ID",
                "AZURE_CLIENT_SECRET",
                "GOOGLE_API_KEY",
                "CHUTES_API_KEY",
                "ZAI_API_KEY",
                "MOONSHOT_API_KEY",
                "DEEPINFRA_API_KEY",
                "KUBETEE_API_KEY",
                "ENGY_API_KEY",
                "MOONMATH_API_KEY",
                "NEAR_API_KEY",
                "GM_NODE_SECRET",
            ],
            "the env file must declare every canonical name in CANONICAL_ALLOWED_ENVS order"
        );
    }

    /// When private-registry credentials are supplied, all three
    /// `DSTACK_DOCKER_*` variables the pre-launch script needs must appear.
    #[test]
    fn render_env_file_writes_registry_credentials() {
        let keys = ProviderKeys::default();
        let creds = RegistryCredentials {
            registry: "ghcr.io".to_owned(),
            username: "miner-bot".to_owned(),
            password: "ghp_token".to_owned(),
        };
        let body = render_env_file(&keys, "node-secret-0001", Some(&creds)).expect("render");
        assert!(body.contains("DSTACK_DOCKER_REGISTRY=ghcr.io\n"));
        assert!(body.contains("DSTACK_DOCKER_USERNAME=miner-bot\n"));
        assert!(body.contains("DSTACK_DOCKER_PASSWORD=ghp_token\n"));
    }

    fn sample_creds() -> RegistryCredentials {
        RegistryCredentials {
            registry: "ghcr.io".to_owned(),
            username: "miner-bot".to_owned(),
            password: "ghp_token".to_owned(),
        }
    }

    /// The rule table and the env file name the same variables, so no value
    /// reaches the file unchecked and no rule is dead.
    #[test]
    fn every_rendered_variable_has_exactly_one_rule() {
        let body = render_env_file(
            &ProviderKeys::default(),
            "node-secret-0001",
            Some(&sample_creds()),
        )
        .expect("render");
        let rendered: Vec<&str> = body
            .lines()
            .map(|line| line.split_once('=').expect("NAME=value").0)
            .collect();
        let ruled: Vec<&str> = crate::env_rules::ENV_VALUE_RULES
            .iter()
            .map(|rule| rule.name)
            .collect();
        assert_eq!(rendered, ruled);
    }

    #[test]
    fn a_value_outside_its_rule_stops_rendering_and_is_not_echoed() {
        for (keys, node_secret, creds, name) in [
            (
                ProviderKeys {
                    google: Some("secret-value\nEXTRA_NAME=1".to_owned()),
                    ..ProviderKeys::default()
                },
                "node-secret-0001",
                None,
                "GOOGLE_API_KEY",
            ),
            (
                ProviderKeys {
                    openai: Some("secret-value#tail".to_owned()),
                    ..ProviderKeys::default()
                },
                "node-secret-0001",
                None,
                "OPENAI_API_KEY",
            ),
            (
                ProviderKeys::default(),
                "secret-value",
                None,
                "GM_NODE_SECRET",
            ),
            (
                ProviderKeys::default(),
                "node-secret-0001",
                Some(RegistryCredentials {
                    password: "secret-value'".to_owned(),
                    ..sample_creds()
                }),
                "DSTACK_DOCKER_PASSWORD",
            ),
        ] {
            let error = render_env_file(&keys, node_secret, creds.as_ref())
                .expect_err("out-of-rule value")
                .to_string();
            assert!(error.contains(name), "{error}");
            assert!(!error.contains("secret-value"), "{error}");
        }
    }

    /// ECMAScript's `\s` and `trim()` set: `WhiteSpace` (with U+FEFF and
    /// every `Zs` character) plus `LineTerminator`.
    fn js_whitespace(ch: char) -> bool {
        const LISTED: [char; 14] = [
            '\t', '\u{b}', '\u{c}', ' ', '\u{a0}', '\u{feff}', '\u{1680}', '\u{202f}', '\u{205f}',
            '\u{3000}', '\n', '\r', '\u{2028}', '\u{2029}',
        ];
        LISTED.contains(&ch) || ('\u{2000}'..='\u{200a}').contains(&ch)
    }

    /// [`js_whitespace`] as a regex class body.
    const JS_SPACE: &str = concat!(
        r"\t\x0B\x0C \xA0\x{FEFF}\x{1680}\x{2000}-\x{200A}\x{202F}\x{205F}\x{3000}",
        r"\n\r\x{2028}\x{2029}",
    );

    /// The `phala` CLI's env-file parser (dotenv's `parse`, as bundled in
    /// phala 1.2.8), ported statement for statement. Rust's `regex` uses the
    /// same leftmost-first semantics as JavaScript's backtracking engine for
    /// this pattern, which has no backreferences; `\s` and `.` are spelled
    /// as ECMAScript defines them.
    fn phala_parse(source: &str) -> Vec<(String, String)> {
        static LINE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            let pattern = concat!(
                r"(?m)(?:^|^)\s*(?:export\s+)?([A-Za-z0-9_.-]+)(?:\s*=\s*?|:\s+?)",
                r#"(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?"#,
                r"\s*(?:#[^\n\r\x{2028}\x{2029}]*)?(?:$|$)",
            )
            .replace(r"\s", &format!("[{JS_SPACE}]"));
            regex::Regex::new(&pattern).expect("parser pattern")
        });
        let source = source.replace("\r\n", "\n").replace('\r', "\n");
        let mut parsed: Vec<(String, String)> = Vec::new();
        for captures in LINE.captures_iter(&source) {
            let key = captures[1].to_owned();
            let raw = captures
                .get(2)
                .map_or("", |value| value.as_str())
                .trim_matches(js_whitespace);
            let first = raw.chars().next();
            let mut value = raw.to_owned();
            if let Some(quote @ ('\'' | '"' | '`')) = first {
                if raw.len() >= 2 && raw.ends_with(quote) {
                    value = raw[1..raw.len() - 1].to_owned();
                }
            }
            if first == Some('"') {
                value = value.replace("\\n", "\n").replace("\\r", "\r");
            }
            match parsed.iter_mut().find(|(existing, _)| *existing == key) {
                Some(entry) => entry.1 = value,
                None => parsed.push((key, value)),
            }
        }
        parsed
    }

    const TRICKY: [char; 28] = [
        'a', 'Z', '0', '-', ';', '+', '&', '(', ' ', '\t', '#', '=', '\'', '"', '`', '\\', '$',
        'n', ':', '/', '\n', '\r', '\u{e9}', '\u{a0}', '\u{feff}', '\u{85}', '\u{2028}', '~',
    ];

    /// Every string up to three characters long over [`TRICKY`], then a
    /// fixed-seed pseudo-random sample of longer ones.
    fn tricky_values() -> Vec<String> {
        let mut values = vec![String::new()];
        let mut frontier = vec![String::new()];
        for _ in 0..3 {
            let mut next = Vec::new();
            for prefix in &frontier {
                for ch in TRICKY {
                    let mut value = prefix.clone();
                    value.push(ch);
                    next.push(value);
                }
            }
            values.extend(next.iter().cloned());
            frontier = next;
        }
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut step = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % 1024).expect("small")
        };
        for _ in 0..3000 {
            let length = 4 + step() % 29;
            values.push((0..length).map(|_| TRICKY[step() % TRICKY.len()]).collect());
        }
        values
    }

    /// Whatever the rules accept, the `phala` CLI reads back byte for byte,
    /// with no entry lost, altered or added. Each value goes into one
    /// variable per charset on its own, so no charset is tested only where
    /// it overlaps another.
    #[test]
    fn accepted_values_round_trip_through_the_phala_parser() {
        let placements: [fn(&mut ProviderKeys, String); 4] = [
            |keys, value| keys.google = Some(value),
            |keys, value| keys.azure_openai_endpoint = Some(value),
            |keys, value| keys.azure_resource_group = Some(value),
            |keys, value| keys.anthropic_upstream = Some(value),
        ];
        let separator_spaces = regex::Regex::new(" *; *").expect("pattern");
        for place in placements {
            let mut accepted = 0;
            let mut refused = 0;
            for value in tricky_values() {
                let mut keys = ProviderKeys {
                    anthropic: Some("before".to_owned()),
                    chutes: Some("after".to_owned()),
                    ..ProviderKeys::default()
                };
                place(&mut keys, value.clone());
                let Ok(body) = render_env_file(&keys, "node-secret-0001", None) else {
                    refused += 1;
                    continue;
                };
                accepted += 1;
                // GOOGLE_API_KEY takes several keys, so it is written with
                // the spaces around each `;` dropped.
                let expected: Vec<(String, String)> = provider_envs(&keys)
                    .into_iter()
                    .chain([("GM_NODE_SECRET", Some("node-secret-0001"))])
                    .map(|(name, value)| {
                        let value = value.unwrap_or("");
                        let value = if name == "GOOGLE_API_KEY" {
                            separator_spaces.replace_all(value, ";").into_owned()
                        } else {
                            value.to_owned()
                        };
                        (name.to_owned(), value)
                    })
                    .collect();
                assert_eq!(phala_parse(&body), expected, "value {value:?}");
            }
            assert!(
                accepted > 10 && refused > 100,
                "{accepted} accepted, {refused} refused"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn env_file_is_private_and_never_follows_a_planted_temp_name() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::NamedTempFile::new().expect("outside file");
        for planted in [".env.tmp", ".env.0", ".env.a"] {
            std::os::unix::fs::symlink(outside.path(), dir.path().join(planted))
                .expect("plant symlink");
        }
        let env_path = dir.path().join(".env");
        let keys = ProviderKeys {
            google: Some("google-key".to_owned()),
            ..ProviderKeys::default()
        };
        write_env_file(&env_path, &keys, "node-secret-0001", None).expect("write");

        let metadata = std::fs::symlink_metadata(&env_path).expect("env metadata");
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let written = std::fs::read_to_string(&env_path).expect("read env");
        assert_eq!(
            written,
            render_env_file(&keys, "node-secret-0001", None).expect("render")
        );
        assert_eq!(
            std::fs::read_to_string(outside.path()).expect("outside"),
            "",
            "credentials must not reach a planted link's target"
        );
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .expect("list dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            [".env", ".env.0", ".env.a", ".env.tmp"],
            "no temp file left"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rewriting_an_existing_env_file_keeps_it_private() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let env_path = dir.path().join(".env");
        std::fs::write(&env_path, "STALE=1\n").expect("stale env");
        std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        write_env_file(
            &env_path,
            &ProviderKeys::default(),
            "node-secret-0001",
            None,
        )
        .expect("write");
        let metadata = std::fs::metadata(&env_path).expect("metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert!(!std::fs::read_to_string(&env_path)
            .expect("read")
            .contains("STALE"));
    }
}
