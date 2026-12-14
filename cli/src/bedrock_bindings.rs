//! Registry bindings and image features for the Bedrock adapters.

use anyhow::{bail, Context as _, Result};
use reqwest::header::CONTENT_TYPE;
use serde::Deserialize;

use crate::{client::build_http_client, network::Network};

pub const BEDROCK_MANTLE_IMAGE_FEATURE: &str = "bedrock-mantle-model-bindings-v1";
/// Image feature for the registry-bound Bedrock Runtime adapter.
pub const BEDROCK_RUNTIME_IMAGE_FEATURE: &str = "bedrock-runtime-bindings-v1";

const RUNTIME_BINDINGS_PATH: &str = "/model-bindings/bedrock/v2";
const MAX_BINDINGS_BODY: usize = 1024 * 1024;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingsSnapshot {
    schema_version: u64,
    network: String,
    revision: u64,
    bindings: Vec<BindingRow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingRow {
    provider: String,
    model: String,
    endpoint: String,
    api_format: String,
    upstream_model: String,
    response_model: String,
    region: String,
    verify_regions: Vec<String>,
    revision: u64,
    #[serde(default, deserialize_with = "present_retention_modes")]
    retention_modes: Option<Vec<String>>,
}

// Only a missing field is absent. An explicit null is invalid on either endpoint.
fn present_retention_modes<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockRuntimeModelBinding {
    pub model: String,
    pub revision: u64,
}

/// Fetch the fixed network-specific Bedrock v2 snapshot used by the measured
/// adapter. The model-binding revision in this response is required to reach
/// the worker route.
///
/// # Errors
/// Returns an error if the fixed registry response is unavailable or invalid.
pub async fn fetch_runtime_model_bindings(
    network: Network,
) -> Result<Vec<BedrockRuntimeModelBinding>> {
    let client = build_http_client()?;
    let url = format!("{}{RUNTIME_BINDINGS_PATH}", network.default_registry_url());
    let response = client
        .get(&url)
        .send()
        .await
        .context("fetch fixed Bedrock Runtime model bindings")?;
    if response.status() != reqwest::StatusCode::OK {
        bail!(
            "fixed Bedrock Runtime binding fetch returned {}",
            response.status()
        );
    }
    if response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
        .is_none_or(|value| !value.trim().eq_ignore_ascii_case("application/json"))
    {
        bail!("fixed Bedrock Runtime binding response is not JSON");
    }
    let mut body = Vec::new();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_BINDINGS_BODY as u64)
    {
        bail!("fixed Bedrock Runtime binding response exceeds the size limit");
    }
    let mut response = response;
    while let Some(chunk) = response
        .chunk()
        .await
        .context("read Bedrock binding response")?
    {
        if body.len().saturating_add(chunk.len()) > MAX_BINDINGS_BODY {
            bail!("fixed Bedrock Runtime binding response exceeds the size limit");
        }
        body.extend_from_slice(&chunk);
    }
    parse_runtime_model_bindings(&body, network)
}

fn parse_runtime_model_bindings(
    bytes: &[u8],
    expected_network: Network,
) -> Result<Vec<BedrockRuntimeModelBinding>> {
    let snapshot: BindingsSnapshot =
        serde_json::from_slice(bytes).context("parse fixed Bedrock Runtime binding response")?;
    if snapshot.schema_version != 2 {
        bail!("fixed Bedrock Runtime binding schema version is unsupported");
    }
    if snapshot.network != expected_network.as_str() {
        bail!("fixed Bedrock Runtime binding response is for a different network");
    }
    if snapshot.revision > MAX_SAFE_INTEGER || snapshot.bindings.len() > 1024 {
        bail!("fixed Bedrock Runtime binding response has invalid bounds");
    }

    let mut seen_runtime_models = std::collections::BTreeSet::new();
    let mut runtime = Vec::new();
    for row in snapshot.bindings {
        if !valid_model_id(&row.model)
            || !valid_model_id(&row.upstream_model)
            || !valid_model_id(&row.response_model)
            || !valid_region(&row.region)
            || row.verify_regions.is_empty()
            || row.verify_regions.len() > 8
            || row
                .verify_regions
                .iter()
                .any(|region| !valid_region(region))
            || row.revision == 0
            || row.revision > snapshot.revision
            || row.revision > MAX_SAFE_INTEGER
        {
            bail!("fixed Bedrock Runtime binding response has an invalid model row");
        }
        match row.endpoint.as_str() {
            "runtime" => {
                let modes = row
                    .retention_modes
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("Runtime binding is missing retention_modes"))?;
                if !valid_retention_modes(modes) {
                    bail!("Runtime binding has invalid retention_modes");
                }
            }
            "mantle" => {
                if row.retention_modes.is_some() {
                    bail!("Mantle binding must not have retention_modes");
                }
            }
            _ => bail!("fixed Bedrock Runtime binding response has an unknown endpoint"),
        }
        if row.provider == "amazon" && row.endpoint == "runtime" && row.api_format == "openai_chat"
        {
            if !seen_runtime_models.insert(row.model.clone()) {
                bail!("fixed Bedrock Runtime binding response has duplicate Amazon models");
            }
            runtime.push(BedrockRuntimeModelBinding {
                model: row.model,
                revision: row.revision,
            });
        }
    }
    Ok(runtime)
}

fn valid_model_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
}

fn valid_region(value: &str) -> bool {
    if value.len() > 32 {
        return false;
    }
    let mut parts = value.split('-');
    let Some(prefix) = parts.next() else {
        return false;
    };
    let middle = parts.by_ref().collect::<Vec<_>>();
    let Some(last) = middle.last() else {
        return false;
    };
    middle.len() >= 2
        && prefix.len() == 2
        && prefix.bytes().all(|byte| byte.is_ascii_lowercase())
        && last.len() == 1
        && last.bytes().all(|byte| byte.is_ascii_digit())
        && middle[..middle.len() - 1]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_lowercase()))
}

fn valid_retention_modes(modes: &[String]) -> bool {
    !modes.is_empty()
        && modes.len() <= 2
        && modes.iter().all(|mode| mode == "none" || mode == "default")
        && modes.windows(2).all(|pair| pair[0] < pair[1])
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "binding parser tests intentionally fail on invalid fixture assumptions"
)]
mod tests {
    use serde_json::{json, Value};

    use crate::network::Network;

    use super::{parse_runtime_model_bindings, BedrockRuntimeModelBinding};

    fn row(model: &str, retention_modes: Value) -> Value {
        let mut row = json!({
            "provider": "amazon",
            "model": model,
            "endpoint": "runtime",
            "api_format": "openai_chat",
            "upstream_model": "global.amazon.ergo-1.0",
            "response_model": "global.amazon.ergo-1.0",
            "region": "us-east-2",
            "verify_regions": ["us-east-2"],
            "revision": 7,
        });
        if !retention_modes.is_null() {
            row["retention_modes"] = retention_modes;
        }
        row
    }

    fn snapshot(row: &Value) -> Value {
        json!({
            "schema_version": 2,
            "network": "mainnet",
            "revision": 9,
            "bindings": [row],
        })
    }

    #[test]
    fn runtime_binding_parser_returns_approved_model_and_revision() {
        let parsed = parse_runtime_model_bindings(
            snapshot(&row("ergo-1.0", json!(["none"])))
                .to_string()
                .as_bytes(),
            Network::Mainnet,
        )
        .expect("valid runtime binding");
        assert_eq!(
            parsed,
            vec![BedrockRuntimeModelBinding {
                model: "ergo-1.0".to_owned(),
                revision: 7,
            }]
        );
    }

    #[test]
    fn runtime_binding_parser_rejects_missing_or_unsorted_retention_modes() {
        for modes in [json!(null), json!([]), json!(["none", "default"])] {
            assert!(parse_runtime_model_bindings(
                snapshot(&row("ergo-1.0", modes)).to_string().as_bytes(),
                Network::Mainnet,
            )
            .is_err());
        }
    }

    #[test]
    fn runtime_binding_parser_rejects_null_modes_on_mantle() {
        let mut mantle = row("claude", json!(null));
        mantle["provider"] = json!("anthropic");
        mantle["endpoint"] = json!("mantle");
        mantle["api_format"] = json!("anthropic_messages");
        mantle["region"] = json!("us-east-1");
        mantle["verify_regions"] = json!(["us-east-1"]);
        mantle["upstream_model"] = json!("anthropic.claude");
        let parse = |row: &Value| {
            parse_runtime_model_bindings(snapshot(row).to_string().as_bytes(), Network::Mainnet)
        };
        assert!(parse(&mantle).is_ok());
        mantle["retention_modes"] = Value::Null;
        assert!(parse(&mantle).is_err());
    }

    #[test]
    fn runtime_binding_parser_rejects_duplicate_json_fields() {
        let payload = br#"{"schema_version":2,"network":"mainnet","revision":9,"bindings":[{"provider":"amazon","model":"ergo-1.0","endpoint":"runtime","api_format":"openai_chat","upstream_model":"global.amazon.ergo-1.0","response_model":"global.amazon.ergo-1.0","region":"us-east-2","verify_regions":["us-east-2"],"revision":7,"retention_modes":["none"],"model":"other"}]}"#;
        assert!(parse_runtime_model_bindings(payload, Network::Mainnet).is_err());
    }
}
