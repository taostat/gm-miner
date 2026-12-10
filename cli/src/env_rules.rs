//! The characters and lengths each deploy env value may have.
//!
//! Every value `gmcli deploy` writes into the CVM's env file is checked
//! against [`ENV_VALUE_RULES`] before the file is rendered. A value outside
//! its variable's charset or length stops the deploy with an error that
//! names the variable and never the value. Every charset is a short allow
//! list with no whitespace, quotes, `#`, `$`, backticks or backslashes, so
//! every accepted value is written unquoted and reads back unchanged.
//! `gmcli deploy` checks the provider keys before building anything.
//!
//! [`ENV_VALUE_RULES`] is the single table; anything else that checks these
//! values reads it, or mirrors it row for row.

use anyhow::{bail, Result};

/// A set of characters a value may be built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    /// ASCII letters, digits and `-`, `_`, `.`, `~`, `+`, `/`, `=`: one
    /// secret. Each punctuation character appears in a provider's format
    /// (see the tests).
    Credential,
    /// [`Charset::Credential`] plus `;`, which separates several keys for
    /// one provider.
    CredentialList,
    /// Lowercase ASCII letters: an upstream selector such as `foundry`.
    Selector,
    /// Lowercase ASCII letters, digits and `-`: a cloud region.
    Region,
    /// ASCII letters, digits and `.`, `-`, `_`, `~`, `:`, `/`: an endpoint URL.
    Url,
    /// ASCII letters, digits, `.` and `-`: a GUID or tenant domain.
    AzureId,
    /// ASCII letters, digits and `.`, `_`, `(`, `)`, `-`: the ASCII subset of
    /// Azure's resource-group naming rules.
    ResourceGroup,
    /// ASCII letters, digits, `_` and `-`.
    NodeSecret,
    /// ASCII letters, digits, `.`, `:` and `-`: a registry host and port.
    RegistryHost,
    /// ASCII letters, digits and `.`, `_`, `@`, `+`, `-`.
    RegistryUser,
    /// Uppercase ASCII letters and digits: an AWS access key ID.
    AwsAccessKeyId,
    /// ASCII letters, digits, `+` and `/`: an AWS secret access key.
    AwsSecretKey,
}

impl Charset {
    /// Whether `ch` belongs to this charset.
    #[must_use]
    pub fn allows(self, ch: char) -> bool {
        let alnum = ch.is_ascii_alphanumeric();
        match self {
            Self::Credential => alnum || CREDENTIAL_PUNCTUATION.contains(ch),
            Self::CredentialList => {
                alnum || CREDENTIAL_PUNCTUATION.contains(ch) || ch == KEY_SEPARATOR
            }
            Self::Selector => ch.is_ascii_lowercase(),
            Self::Region => ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-',
            Self::Url => alnum || ".-_~:/".contains(ch),
            Self::AzureId => alnum || ".-".contains(ch),
            Self::ResourceGroup => alnum || "._()-".contains(ch),
            Self::NodeSecret => alnum || "_-".contains(ch),
            Self::RegistryHost => alnum || ".:-".contains(ch),
            Self::RegistryUser => alnum || "._@+-".contains(ch),
            Self::AwsAccessKeyId => ch.is_ascii_uppercase() || ch.is_ascii_digit(),
            Self::AwsSecretKey => alnum || "+/".contains(ch),
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::Credential => "letters, digits and - _ . ~ + / =",
            Self::CredentialList => {
                "letters, digits and - _ . ~ + / =, with ';' and no spaces between keys"
            }
            Self::Selector => "lowercase letters",
            Self::Region => "lowercase letters, digits and '-'",
            Self::Url => "letters, digits and . - _ ~ : /",
            Self::AzureId => "letters, digits, '.' and '-'",
            Self::ResourceGroup => "letters, digits and . _ ( ) -",
            Self::NodeSecret => "letters, digits, '_' and '-'",
            Self::RegistryHost => "letters, digits, '.', ':' and '-'",
            Self::RegistryUser => "letters, digits and . _ @ + -",
            Self::AwsAccessKeyId => "uppercase letters and digits",
            Self::AwsSecretKey => "letters, digits, '+' and '/'",
        }
    }
}

/// One env variable's rule. An empty value means "not configured" and is
/// accepted when `min_len` is 0.
#[derive(Debug, Clone, Copy)]
pub struct EnvValueRule {
    /// The env variable name.
    pub name: &'static str,
    /// The characters its value may contain.
    pub charset: Charset,
    /// The shortest accepted value, in bytes.
    pub min_len: usize,
    /// The longest accepted value, in bytes.
    pub max_len: usize,
}

const fn rule(name: &'static str, charset: Charset, max_len: usize) -> EnvValueRule {
    EnvValueRule {
        name,
        charset,
        min_len: 0,
        max_len,
    }
}

/// Punctuation provider secrets use: `-` and `_` (Anthropic, `OpenAI`,
/// Google, NEAR, `KubeTEE`), `.` (Chutes, Z.ai), `~` (Microsoft Entra client
/// secrets), `+`, `/` and `=` (base64 Bedrock API keys).
const CREDENTIAL_PUNCTUATION: &str = "-_.~+/=";

/// Separates several keys configured for one provider.
const KEY_SEPARATOR: char = ';';

/// Room for several keys separated by `;`.
const KEYS_MAX: usize = 4096;

/// Room for one cloud secret.
const SECRET_MAX: usize = 1024;

/// Room for a short-term Bedrock API key: base64 of a presigned URL that
/// carries an STS session token.
const BEDROCK_KEY_MAX: usize = 8192;

/// Every variable the deploy env file can carry, and what its value may be.
pub const ENV_VALUE_RULES: [EnvValueRule; 35] = [
    rule("ANTHROPIC_API_KEY", Charset::CredentialList, KEYS_MAX),
    rule("ANTHROPIC_UPSTREAM", Charset::Selector, 16),
    rule("BEDROCK_REGION", Charset::Region, 32),
    rule("BEDROCK_API_KEY", Charset::Credential, BEDROCK_KEY_MAX),
    // AWS bounds access key IDs to 16–128 characters; IAM user secrets are 40.
    rule(
        "BEDROCK_RUNTIME_ACCESS_KEY_ID",
        Charset::AwsAccessKeyId,
        128,
    ),
    rule(
        "BEDROCK_RUNTIME_SECRET_ACCESS_KEY",
        Charset::AwsSecretKey,
        128,
    ),
    rule("AZURE_FOUNDRY_ENDPOINT", Charset::Url, 256),
    rule("AZURE_FOUNDRY_API_KEY", Charset::Credential, SECRET_MAX),
    rule("AZURE_FOUNDRY_TENANT_ID", Charset::AzureId, 128),
    rule("AZURE_FOUNDRY_SUBSCRIPTION_ID", Charset::AzureId, 128),
    rule("AZURE_FOUNDRY_RESOURCE_GROUP", Charset::ResourceGroup, 90),
    rule("AZURE_FOUNDRY_CLIENT_ID", Charset::AzureId, 128),
    rule("AZURE_FOUNDRY_CLIENT_SECRET", Charset::Credential, 256),
    rule("OPENAI_API_KEY", Charset::CredentialList, KEYS_MAX),
    rule("OPENAI_UPSTREAM", Charset::Selector, 16),
    rule("AZURE_OPENAI_ENDPOINT", Charset::Url, 256),
    rule("AZURE_OPENAI_API_KEY", Charset::Credential, SECRET_MAX),
    rule("AZURE_TENANT_ID", Charset::AzureId, 128),
    rule("AZURE_SUBSCRIPTION_ID", Charset::AzureId, 128),
    rule("AZURE_RESOURCE_GROUP", Charset::ResourceGroup, 90),
    rule("AZURE_CLIENT_ID", Charset::AzureId, 128),
    rule("AZURE_CLIENT_SECRET", Charset::Credential, 256),
    rule("GOOGLE_API_KEY", Charset::CredentialList, KEYS_MAX),
    rule("CHUTES_API_KEY", Charset::CredentialList, KEYS_MAX),
    rule("ZAI_API_KEY", Charset::CredentialList, KEYS_MAX),
    rule("MOONSHOT_API_KEY", Charset::CredentialList, KEYS_MAX),
    rule("DEEPINFRA_API_KEY", Charset::CredentialList, KEYS_MAX),
    rule("KUBETEE_API_KEY", Charset::CredentialList, KEYS_MAX),
    rule("ENGY_API_KEY", Charset::CredentialList, KEYS_MAX),
    rule("MOONMATH_API_KEY", Charset::CredentialList, KEYS_MAX),
    rule("NEAR_API_KEY", Charset::CredentialList, KEYS_MAX),
    // The registry bounds node secrets to 16–128 characters.
    EnvValueRule {
        name: "GM_NODE_SECRET",
        charset: Charset::NodeSecret,
        min_len: 16,
        max_len: 128,
    },
    rule("DSTACK_DOCKER_REGISTRY", Charset::RegistryHost, 255),
    rule("DSTACK_DOCKER_USERNAME", Charset::RegistryUser, 256),
    rule("DSTACK_DOCKER_PASSWORD", Charset::Credential, SECRET_MAX),
];

/// Check `value` against the rule for `name` and return the form to write.
///
/// On a variable that accepts several keys, ASCII spaces directly around
/// each `;` are dropped first, so a saved `sk-a; sk-b` is written as
/// `sk-a;sk-b`. Every other value is checked exactly as given.
///
/// # Errors
/// Returns an error naming `name`, and never quoting `value`, when the value
/// is too short, too long or holds a character outside the variable's
/// charset, or when `name` has no rule.
pub fn env_value_to_write(name: &str, value: &str) -> Result<String> {
    let Some(rule) = ENV_VALUE_RULES.iter().find(|rule| rule.name == name) else {
        bail!("{name} has no value rule; add it to ENV_VALUE_RULES");
    };
    let value = if rule.charset == Charset::CredentialList {
        trim_spaces_around_separators(value)
    } else {
        value.to_owned()
    };
    if value.len() < rule.min_len || value.len() > rule.max_len {
        bail!(
            "{name} must be {}–{} characters long; it is {}",
            rule.min_len,
            rule.max_len,
            value.len()
        );
    }
    if let Some(position) = value.chars().position(|ch| !rule.charset.allows(ch)) {
        if rule.charset == Charset::ResourceGroup && !value.is_ascii() {
            bail!(
                "{name} contains a non-ASCII character at position {}; use a resource group \
                 whose name is ASCII only ({})",
                position + 1,
                rule.charset.describe()
            );
        }
        bail!(
            "{name} has a character it may not contain at position {}; set it again using only {}",
            position + 1,
            rule.charset.describe()
        );
    }
    Ok(value)
}

/// [`env_value_to_write`] without the value.
///
/// # Errors
/// As [`env_value_to_write`].
pub fn check_env_value(name: &str, value: &str) -> Result<()> {
    env_value_to_write(name, value).map(drop)
}

/// Drop ASCII spaces directly before or after each [`KEY_SEPARATOR`], and
/// nothing else.
fn trim_spaces_around_separators(value: &str) -> String {
    let segments: Vec<&str> = value.split(KEY_SEPARATOR).collect();
    let last = segments.len() - 1;
    let mut trimmed = Vec::with_capacity(segments.len());
    for (index, segment) in segments.into_iter().enumerate() {
        let mut segment = segment;
        if index > 0 {
            segment = segment.trim_start_matches(' ');
        }
        if index < last {
            segment = segment.trim_end_matches(' ');
        }
        trimmed.push(segment);
    }
    trimmed.join(&KEY_SEPARATOR.to_string())
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test assertions intentionally panic on unexpected values"
)]
mod tests {
    use super::*;

    /// Synthetic values in each provider's key shape. Every punctuation
    /// character [`CREDENTIAL_PUNCTUATION`] allows is used by one of them.
    #[test]
    fn provider_key_shapes_are_accepted() {
        for (name, value) in [
            // Anthropic: `sk-ant-api03-` then base64url (`-`, `_`).
            ("ANTHROPIC_API_KEY", "sk-ant-api03-AbC_dEf-123"),
            // OpenAI project keys: `sk-proj-` then base64url (`-`, `_`).
            ("OPENAI_API_KEY", "sk-proj-AbC123_dEf-456"),
            // Google API keys: `AIza` then 35 of `[0-9A-Za-z_-]`.
            ("GOOGLE_API_KEY", "AIzaSyA-0123456789_abcdefghijklmnopq"),
            // Chutes: `cpk_` then dot-separated hex/alphanumeric parts.
            ("CHUTES_API_KEY", "cpk_0123abcd.4567efgh.ijkl"),
            // DeepInfra: alphanumeric, `-` in the observed shape.
            ("DEEPINFRA_API_KEY", "AbCdEf0123-456789"),
            // Moonshot: `sk-` then alphanumerics.
            ("MOONSHOT_API_KEY", "sk-AbCdEf0123456789"),
            // Z.ai: `<id>.<secret>`.
            ("ZAI_API_KEY", "0123abcd.EfGh4567"),
            // KubeTEE and NEAR: alphanumerics with `-` in the observed shape.
            ("KUBETEE_API_KEY", "kt-AbCdEf0123456789"),
            ("NEAR_API_KEY", "sk-AbCdEf0123456789"),
            // Engy and Moonmath: OpenAI-style bearer tokens.
            ("ENGY_API_KEY", "sk-AbCdEf0123456789"),
            ("MOONMATH_API_KEY", "sk-AbCdEf0123456789"),
            // Bedrock API keys: `ABSK` then base64 (`+`, `/`, `=`).
            ("BEDROCK_API_KEY", "ABSKQmVkcm9jaw+/AbC=="),
            // AWS IAM access keys: `AKIA` then 16 uppercase alphanumerics, and
            // a 40-character base64 secret (`+`, `/`).
            ("BEDROCK_RUNTIME_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            (
                "BEDROCK_RUNTIME_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
            ("BEDROCK_RUNTIME_SECRET_ACCESS_KEY", "AbC+dEf/0123"),
            // Azure OpenAI and Foundry keys: 32 hex or 84 alphanumerics.
            ("AZURE_OPENAI_API_KEY", "0123456789abcdef0123456789ABCDEF"),
            ("AZURE_FOUNDRY_API_KEY", &"Ab0".repeat(28)),
            // Microsoft Entra client secrets carry `~`, `.`, `_` and `-`.
            ("AZURE_CLIENT_SECRET", "Abc8Q~dEf.gHi_jKl-mNo"),
            ("OPENAI_API_KEY", "sk-first;sk-second"),
            ("DSTACK_DOCKER_PASSWORD", "ghp_AbC123dEf456"),
            (
                "AZURE_FOUNDRY_ENDPOINT",
                "https://acct.services.ai.azure.com/",
            ),
            ("AZURE_TENANT_ID", "72f988bf-86f1-41af-91ab-2d7cd011db47"),
            ("AZURE_TENANT_ID", "contoso.onmicrosoft.com"),
            // Azure resource-group names may hold `.`, `_`, `(`, `)` and `-`.
            ("AZURE_RESOURCE_GROUP", "rg_gm.miner-(east)"),
            ("ANTHROPIC_UPSTREAM", "foundry"),
            ("BEDROCK_REGION", "us-east-1"),
            ("GM_NODE_SECRET", &"0123456789abcdef".repeat(4)),
            ("DSTACK_DOCKER_REGISTRY", "registry.example.com:5000"),
            ("DSTACK_DOCKER_USERNAME", "miner.bot_1@example.com"),
            // Quay robot accounts are named `<namespace>+<robot>`.
            ("DSTACK_DOCKER_USERNAME", "mycompany+deploy"),
            ("GOOGLE_API_KEY", ""),
        ] {
            let result = check_env_value(name, value);
            assert!(result.is_ok(), "{name}: {result:?}");
        }
    }

    #[test]
    fn credentials_refuse_whitespace_quotes_and_expansion_characters() {
        for bad in [
            ' ', '\t', '\n', '\r', '\'', '"', '#', '$', '`', '\\', '\u{7f}', '\u{0}', '\u{e9}',
            '\u{a0}', '\u{feff}', '\u{2028}',
        ] {
            let value = format!("sk-abc{bad}def");
            let error = check_env_value("OPENAI_API_KEY", &value)
                .expect_err("refused")
                .to_string();
            assert!(error.contains("OPENAI_API_KEY"), "{error}");
            assert!(!error.contains("sk-abc"), "{error}");
        }
    }

    /// Punctuation no provider format uses stays out, and `;` is only a
    /// separator where several keys are allowed.
    #[test]
    fn credentials_refuse_punctuation_no_provider_format_needs() {
        for bad in "!%&()*,:<>?@[]^{|}".chars() {
            let value = format!("sk-abc{bad}def");
            assert!(
                check_env_value("OPENAI_API_KEY", &value).is_err(),
                "{bad:?}"
            );
            assert!(
                check_env_value("BEDROCK_API_KEY", &value).is_err(),
                "{bad:?}"
            );
        }
        assert!(check_env_value("OPENAI_API_KEY", "sk-a;sk-b").is_ok());
        for single in [
            "BEDROCK_API_KEY",
            "AZURE_OPENAI_API_KEY",
            "AZURE_CLIENT_SECRET",
            "DSTACK_DOCKER_PASSWORD",
        ] {
            assert!(check_env_value(single, "key-a;key-b").is_err(), "{single}");
        }
    }

    #[test]
    fn every_charset_refuses_shell_and_dotenv_syntax() {
        for rule in ENV_VALUE_RULES {
            for bad in [' ', '\n', '\'', '"', '#', '$', '`', '\\'] {
                assert!(!rule.charset.allows(bad), "{} allows {bad:?}", rule.name);
            }
        }
    }

    #[test]
    fn narrow_charsets_refuse_what_their_values_never_hold() {
        for (name, value) in [
            ("ANTHROPIC_UPSTREAM", "Foundry"),
            ("BEDROCK_REGION", "us_east_1"),
            (
                "AZURE_FOUNDRY_ENDPOINT",
                "https://acct.services.ai.azure.com/?x=1",
            ),
            ("AZURE_TENANT_ID", "tenant/one"),
            ("AZURE_RESOURCE_GROUP", "rg;other"),
            ("GM_NODE_SECRET", "0123456789abcdef.0123"),
            ("DSTACK_DOCKER_REGISTRY", "ghcr.io/org"),
            ("DSTACK_DOCKER_USERNAME", "miner:bot"),
            ("BEDROCK_RUNTIME_ACCESS_KEY_ID", "akiaiosfodnn7example"),
            ("BEDROCK_RUNTIME_ACCESS_KEY_ID", "AKIA-IOSFODNN7"),
            ("BEDROCK_RUNTIME_ACCESS_KEY_ID", "AKIA_IOSFODNN7"),
            ("BEDROCK_RUNTIME_ACCESS_KEY_ID", &"A".repeat(129)),
            ("BEDROCK_RUNTIME_SECRET_ACCESS_KEY", "wJalrXUtnFEMI=K7MDENG"),
            ("BEDROCK_RUNTIME_SECRET_ACCESS_KEY", "wJalrXUtnFEMI-K7MDENG"),
            ("BEDROCK_RUNTIME_SECRET_ACCESS_KEY", "wJalr;XUtnFEMI"),
            ("BEDROCK_RUNTIME_SECRET_ACCESS_KEY", &"a".repeat(129)),
        ] {
            assert!(
                check_env_value(name, value).is_err(),
                "{name} accepted {value:?}"
            );
        }
    }

    /// A short-term Bedrock API key is `bedrock-api-key-` plus base64 of a
    /// presigned URL whose query carries the STS session token, so it runs
    /// well past a thousand characters.
    #[test]
    fn short_term_bedrock_keys_fit() {
        let key = format!(
            "bedrock-api-key-{}=",
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ+/".repeat(60)
        );
        assert!(key.len() > 1600);
        assert!(check_env_value("BEDROCK_API_KEY", &key).is_ok());
        assert!(check_env_value("BEDROCK_API_KEY", &"a".repeat(BEDROCK_KEY_MAX + 1)).is_err());
    }

    #[test]
    fn spaces_around_key_separators_are_dropped_and_nothing_else() {
        let written = |value: &str| env_value_to_write("OPENAI_API_KEY", value);
        assert_eq!(written("sk-a; sk-b").expect("normalised"), "sk-a;sk-b");
        assert_eq!(
            written("sk-a  ;  sk-b;sk-c").expect("normalised"),
            "sk-a;sk-b;sk-c"
        );
        assert!(
            written(" sk-a;sk-b").is_err(),
            "leading space is not next to ';'"
        );
        assert!(
            written("sk-a;sk-b ").is_err(),
            "trailing space is not next to ';'"
        );
        assert!(written("sk-a;\tsk-b").is_err(), "only spaces are dropped");
        assert!(
            written("sk a;sk-b").is_err(),
            "a space inside a key stays refused"
        );
        assert!(
            env_value_to_write("BEDROCK_API_KEY", "key-a; key-b").is_err(),
            "single-secret variables are not normalised"
        );
    }

    #[test]
    fn non_ascii_resource_groups_are_refused_with_the_fix() {
        let error = check_env_value("AZURE_RESOURCE_GROUP", "rg-\u{e9}quipe")
            .expect_err("non-ASCII")
            .to_string();
        assert!(error.contains("ASCII only"), "{error}");
        assert!(!error.contains("quipe"), "{error}");
    }

    #[test]
    fn lengths_are_bounded() {
        assert!(check_env_value("GM_NODE_SECRET", "").is_err());
        assert!(check_env_value("GM_NODE_SECRET", &"a".repeat(15)).is_err());
        assert!(check_env_value("GM_NODE_SECRET", &"a".repeat(16)).is_ok());
        assert!(check_env_value("GM_NODE_SECRET", &"a".repeat(128)).is_ok());
        assert!(check_env_value("GM_NODE_SECRET", &"a".repeat(129)).is_err());
        assert!(check_env_value("OPENAI_API_KEY", &"a".repeat(KEYS_MAX)).is_ok());
        assert!(check_env_value("OPENAI_API_KEY", &"a".repeat(KEYS_MAX + 1)).is_err());
        assert!(check_env_value("AZURE_RESOURCE_GROUP", &"a".repeat(91)).is_err());
    }

    #[test]
    fn an_unknown_variable_is_refused() {
        assert!(check_env_value("UNRULED_NAME", "value").is_err());
    }
}
