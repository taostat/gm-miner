//! Env-file and `docker-compose.yaml` rendering for `gmcli deploy`.

use anyhow::{bail, Context, Result};

use crate::config::ProviderKeys;
use crate::deploy::registry_auth::RegistryCredentials;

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
/// configured key gets `NAME=<quoted value>`, an unset key gets a bare `NAME=`
/// (empty value). The `phala` CLI derives the CVM's measured `allowed_envs`
/// from the `.env` line keys, keeping any key whose line is non-blank
/// regardless of its value, so emitting every name fixes `allowed_envs` to
/// the canonical set ([`compose_hash::CANONICAL_ALLOWED_ENVS`]) and makes
/// every miner produce the same `compose_hash` no matter which providers
/// they configured. An empty value is harmless: that upstream just returns
/// 401, the registry capability probe excludes it, and no pool forms. The
/// name order matches `CANONICAL_ALLOWED_ENVS`.
///
/// Values are quoted so the `phala` CLI reads back exactly the configured
/// bytes; see [`quote_env_value`].
///
/// The filesystem write is kept separate so the exact env-file contents can
/// be asserted in tests without touching disk.
///
/// # Errors
/// Returns an error naming the variable when a value has no form the `phala`
/// CLI reads back unchanged.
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
        lines.push_str(name);
        lines.push('=');
        lines.push_str(&quote_env_value(name, value.unwrap_or(""))?);
        lines.push('\n');
    }
    Ok(lines)
}

/// Quote one env-file value so the `phala` CLI's parser returns it byte for
/// byte.
///
/// That parser (dotenv's) trims unquoted values and cuts them at `#`. It
/// applies no escapes inside single quotes or backticks; inside double quotes
/// it turns the two-character sequences `\n` and `\r` into line breaks. A
/// quoted value ends at the first matching quote not preceded by a
/// backslash. So the value is wrapped in the first of `'`, `` ` `` and `"`
/// it does not contain, using `"` only when the value holds no `\n` or `\r`
/// sequence. A value no quote can carry (one ending in a backslash, or
/// holding every usable quote) is written bare when the parser leaves it
/// intact that way.
///
/// # Errors
/// A value with a line break, or one that has neither form, is refused. The
/// error names `name`, never the value.
fn quote_env_value(name: &str, value: &str) -> Result<String> {
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
        bail!(
            "{name} contains a line break, which the deploy env file cannot carry; \
             set it again without one"
        );
    }
    let double_quote_safe = !value.contains("\\n") && !value.contains("\\r");
    let quote = ['\'', '`', '"']
        .into_iter()
        .find(|&quote| !value.contains(quote) && (quote != '"' || double_quote_safe))
        .filter(|_| !value.ends_with('\\'));
    if let Some(quote) = quote {
        return Ok(format!("{quote}{value}{quote}"));
    }
    if bare_value_survives(value) {
        return Ok(value.to_owned());
    }
    bail!(
        "{name} combines quote characters with '#', a trailing backslash or leading or \
         trailing whitespace in a way the deploy env file cannot carry; set it again \
         without one of them"
    )
}

/// Whether the parser reads `value`, written unquoted, back unchanged: it
/// must hold no `#`, must not open with a quote, and must have nothing at
/// either end that trimming removes.
fn bare_value_survives(value: &str) -> bool {
    !value.contains('#')
        && !value.starts_with(['\'', '"', '`'])
        && !value.starts_with(js_whitespace)
        && !value.ends_with(js_whitespace)
}

/// The characters JavaScript's `trim()` and `\s` match: `WhiteSpace` (with
/// U+FEFF and every `Zs` character) plus `LineTerminator`. Rust's
/// `char::is_whitespace` differs on U+FEFF and U+0085.
fn js_whitespace(ch: char) -> bool {
    const LISTED: [char; 14] = [
        '\t', '\u{b}', '\u{c}', ' ', '\u{a0}', '\u{feff}', '\u{1680}', '\u{202f}', '\u{205f}',
        '\u{3000}', '\n', '\r', '\u{2028}', '\u{2029}',
    ];
    LISTED.contains(&ch) || ('\u{2000}'..='\u{200a}').contains(&ch)
}

fn provider_envs(env_vars: &ProviderKeys) -> Vec<(&'static str, Option<&str>)> {
    vec![
        ("ANTHROPIC_API_KEY", env_vars.anthropic.as_deref()),
        ("ANTHROPIC_UPSTREAM", env_vars.anthropic_upstream.as_deref()),
        ("BEDROCK_REGION", env_vars.bedrock_region.as_deref()),
        ("BEDROCK_API_KEY", env_vars.bedrock_api_key.as_deref()),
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
        let body = render_env_file(&keys, "node-secret-xyz", None).expect("render");
        assert!(body.contains("ANTHROPIC_API_KEY='sk-ant'\n"));
        assert!(body.contains("CHUTES_API_KEY='cpk-chutes'\n"));
        assert!(body.contains("ZAI_API_KEY='zai-key'\n"));
        assert!(body.contains("GM_NODE_SECRET='node-secret-xyz'\n"));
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
    fn render_env_file_preserves_semicolon_multikey_values() {
        let keys = ProviderKeys {
            anthropic: Some("sk-ant-a; sk-ant-b ".to_owned()),
            openai: Some("sk-a;sk-b".to_owned()),
            ..ProviderKeys::default()
        };
        let body = render_env_file(&keys, "node-secret", None).expect("render");
        assert!(body.contains("ANTHROPIC_API_KEY='sk-ant-a; sk-ant-b '\n"));
        assert!(body.contains("OPENAI_API_KEY='sk-a;sk-b'\n"));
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
        let body = render_env_file(&keys, "node-secret", None).expect("render");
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
        let body = render_env_file(&keys, "node-secret", Some(&creds)).expect("render");
        assert!(body.contains("DSTACK_DOCKER_REGISTRY='ghcr.io'\n"));
        assert!(body.contains("DSTACK_DOCKER_USERNAME='miner-bot'\n"));
        assert!(body.contains("DSTACK_DOCKER_PASSWORD='ghp_token'\n"));
    }

    /// [`js_whitespace`] as a regex class body.
    const JS_SPACE: &str = concat!(
        r"\t\x0B\x0C \xA0\x{FEFF}\x{1680}\x{2000}-\x{200A}\x{202F}\x{205F}\x{3000}",
        r"\n\r\x{2028}\x{2029}",
    );

    /// The `phala` CLI's env-file parser (dotenv's `parse`, as bundled in
    /// phala 1.2.8), ported statement for statement. Rust's `regex` uses the
    /// same leftmost-first semantics as JavaScript's backtracking engine for
    /// this pattern, which has no backreferences. `\s` and `.` are spelled
    /// as ECMAScript defines them. One difference remains: JavaScript's
    /// multiline `$` also matches before U+2028/U+2029, which rendering
    /// refuses, so no rendered body contains them.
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

    /// Bare values ending in each quote character, as rendering writes
    /// values that hold all three. A quoted value that fails to close runs
    /// on to the next line ending in its quote, so each is tried on its own.
    const DANGLING_QUOTES: [&str; 3] = ["b`\"'", "c'\"`", "d'`\""];

    /// Whether some form of `value` reads back unchanged ahead of each of
    /// [`DANGLING_QUOTES`]: bare, or inside a quote it does not contain.
    ///
    /// Two shapes are left out on purpose, because whether they survive
    /// depends on how the parser's quoted branch backtracks over the rest of
    /// the file, and rendering does not reason about that: a value inside a
    /// quote it contains (the parser may fall back to its unquoted branch
    /// and strip the outer quotes), and a bare value opening with a quote
    /// (a later line ending in that quote can close it). The parser's
    /// only escape, `\n`/`\r` in double quotes, produces line breaks, which
    /// rendering refuses by policy.
    fn some_form_round_trips(value: &str) -> bool {
        let quoted = ['\'', '`', '"']
            .into_iter()
            .filter(|&quote| !value.contains(quote))
            .map(|quote| format!("{quote}{value}{quote}"));
        let bare = (!value.starts_with(['\'', '`', '"'])).then(|| value.to_owned());
        bare.into_iter().chain(quoted).any(|form| {
            DANGLING_QUOTES.iter().all(|next| {
                phala_parse(&format!("A={form}\nB={next}\n"))
                    == [
                        ("A".to_owned(), value.to_owned()),
                        ("B".to_owned(), (*next).to_owned()),
                    ]
            })
        })
    }

    const TRICKY: [char; 22] = [
        'a', 'Z', '0', ' ', '\t', '#', '=', '\'', '"', '`', '\\', '$', 'n', 'r', ':', '\n', '\r',
        '\u{e9}', '\u{a0}', '\u{feff}', '\u{85}', '\u{2028}',
    ];

    /// Every string up to three characters long over [`TRICKY`], values
    /// that need the bare form next to each thing that breaks it, then a
    /// fixed-seed pseudo-random sample of longer ones.
    fn tricky_values() -> Vec<String> {
        let mut values: Vec<String> = [
            "",
            "a\\",
            "a'`\"",
            "a'`\" ",
            " a'`\"",
            "a'`\"#",
            "a'`\"\u{a0}",
            "\u{feff}a\\",
            "a #\\",
            "'a\\",
        ]
        .map(str::to_owned)
        .to_vec();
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
        for _ in 0..3000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let length = 4 + usize::try_from(state % 29).expect("small");
            let mut value = String::new();
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                value.push(TRICKY[usize::try_from(state % 22).expect("small")]);
            }
            values.push(value);
        }
        values
    }

    /// Each value is rendered as a provider key, with neighbours on both
    /// sides, and parsed back as the `phala` CLI would: either every entry
    /// round-trips exactly (no entry lost, altered or added), or rendering
    /// refuses the value and it holds a line break or has no form at all
    /// that reads back unchanged.
    #[test]
    fn env_values_round_trip_through_the_phala_parser_or_are_refused() {
        let mut refused = 0;
        for value in tricky_values() {
            for next in DANGLING_QUOTES {
                let keys = ProviderKeys {
                    anthropic: Some("before#x".to_owned()),
                    google: Some(value.clone()),
                    chutes: Some(next.to_owned()),
                    ..ProviderKeys::default()
                };
                match render_env_file(&keys, "node-secret", None) {
                    Ok(body) => {
                        let expected: Vec<(String, String)> = provider_envs(&keys)
                            .into_iter()
                            .chain([("GM_NODE_SECRET", Some("node-secret"))])
                            .map(|(name, configured)| {
                                (name.to_owned(), configured.unwrap_or("").to_owned())
                            })
                            .collect();
                        assert_eq!(phala_parse(&body), expected, "value {value:?}\n{body}");
                    }
                    Err(error) => {
                        refused += 1;
                        assert!(
                            value.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
                                || !some_form_round_trips(&value),
                            "{value:?} refused: {error}"
                        );
                        let message = error.to_string();
                        assert!(message.contains("GOOGLE_API_KEY"), "{message}");
                    }
                }
            }
        }
        assert!(refused > 0, "the sample must exercise refusal");
    }

    /// The parser silently changed these before they were quoted: `#` cut
    /// the value, outer spaces were trimmed, and a line break added an entry.
    #[test]
    fn values_the_unquoted_form_altered_are_carried_or_refused() {
        for value in [
            "key#suffix",
            "  spaced  ",
            "$HOME",
            "it's",
            "a\"b",
            "`x`'y'",
        ] {
            let keys = ProviderKeys {
                openai: Some(value.to_owned()),
                ..ProviderKeys::default()
            };
            let body = render_env_file(&keys, "node-secret", None).expect("render");
            let parsed = phala_parse(&body);
            let openai = parsed
                .iter()
                .find(|(name, _)| name == "OPENAI_API_KEY")
                .expect("OPENAI_API_KEY");
            assert_eq!(openai.1, value);
        }
        let keys = ProviderKeys {
            openai: Some("secret-value\nEXTRA_NAME=1".to_owned()),
            ..ProviderKeys::default()
        };
        let error = render_env_file(&keys, "node-secret", None)
            .expect_err("a line break must be refused")
            .to_string();
        assert!(error.contains("OPENAI_API_KEY"), "{error}");
        assert!(!error.contains("secret-value"), "{error}");
    }

    #[test]
    fn registry_password_and_node_secret_are_checked_too() {
        let keys = ProviderKeys::default();
        let error = render_env_file(&keys, " node\\", None)
            .expect_err("leading space and trailing backslash")
            .to_string();
        assert!(error.contains("GM_NODE_SECRET"), "{error}");
        let creds = RegistryCredentials {
            registry: "ghcr.io".to_owned(),
            username: "miner-bot".to_owned(),
            password: "line\nbreak".to_owned(),
        };
        let error = render_env_file(&keys, "node-secret", Some(&creds))
            .expect_err("line break")
            .to_string();
        assert!(error.contains("DSTACK_DOCKER_PASSWORD"), "{error}");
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
        write_env_file(&env_path, &keys, "node-secret", None).expect("write");

        let metadata = std::fs::symlink_metadata(&env_path).expect("env metadata");
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let written = std::fs::read_to_string(&env_path).expect("read env");
        assert_eq!(
            written,
            render_env_file(&keys, "node-secret", None).expect("render")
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
        write_env_file(&env_path, &ProviderKeys::default(), "node-secret", None).expect("write");
        let metadata = std::fs::metadata(&env_path).expect("metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert!(!std::fs::read_to_string(&env_path)
            .expect("read")
            .contains("STALE"));
    }
}
