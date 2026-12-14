//! Registry bindings and image features for the Bedrock adapters.

use anyhow::{bail, Context as _, Result};
use gm_bedrock_verify::{
    valid_model_id, valid_region, valid_runtime_retention_modes, valid_runtime_selector,
    MAX_MODEL_ID_BYTES,
};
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

    let mut seen_models = std::collections::BTreeSet::new();
    let mut runtime = Vec::new();
    for row in snapshot.bindings {
        let mut regions = std::collections::BTreeSet::new();
        if !valid_model_id(&row.provider)
            || row.provider.len() > 20
            || !valid_model_id(&row.model)
            || !seen_models.insert(row.model.clone())
            || !matches!(
                row.api_format.as_str(),
                "openai_chat" | "anthropic_messages"
            )
            || !valid_model_id(&row.response_model)
            || !valid_region(&row.region)
            || !row.verify_regions.contains(&row.region)
            || row.verify_regions.len() > 8
            || row
                .verify_regions
                .iter()
                .any(|region| !valid_region(region) || !regions.insert(region))
            || row.revision == 0
            || row.revision > snapshot.revision
            || row.revision > MAX_SAFE_INTEGER
        {
            bail!("fixed Bedrock Runtime binding response has an invalid model row");
        }
        match row.endpoint.as_str() {
            "runtime" => {
                if !valid_runtime_selector(&row.upstream_model) {
                    bail!("Runtime binding has an invalid selector");
                }
                let modes = row
                    .retention_modes
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("Runtime binding is missing retention_modes"))?;
                if !valid_runtime_retention_modes(&row.provider, &row.model, modes) {
                    bail!("Runtime binding has invalid retention_modes");
                }
            }
            "mantle" => {
                if row.provider != "anthropic"
                    || row.api_format != "anthropic_messages"
                    || row.region != "us-east-1"
                    || row.upstream_model.len() > MAX_MODEL_ID_BYTES
                    || !row
                        .upstream_model
                        .strip_prefix("anthropic.")
                        .is_some_and(valid_model_id)
                {
                    bail!("fixed Bedrock Runtime binding response has an invalid Mantle row");
                }
                if row.retention_modes.is_some() {
                    bail!("Mantle binding must not have retention_modes");
                }
            }
            _ => bail!("fixed Bedrock Runtime binding response has an unknown endpoint"),
        }
        if row.provider == "amazon" && row.endpoint == "runtime" && row.api_format == "openai_chat"
        {
            runtime.push(BedrockRuntimeModelBinding {
                model: row.model,
                revision: row.revision,
            });
        }
    }
    Ok(runtime)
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
    fn probe_rejects_rows_the_worker_cannot_install() {
        let ergo = row("ergo-1.0", json!(["none"]));
        let parse = |value: &Value| {
            parse_runtime_model_bindings(value.to_string().as_bytes(), Network::Mainnet)
        };
        for (field, value) in [
            ("verify_regions", json!(["us-west-2"])),
            ("verify_regions", json!(["us-east-2", "us-east-2"])),
            ("upstream_model", json!("unnamespaced")),
            ("retention_modes", json!(["default", "none"])),
        ] {
            let mut binding = ergo.clone();
            binding[field] = value;
            assert!(parse(&snapshot(&binding)).is_err(), "{field}");
        }
        let mut duplicate = ergo.clone();
        duplicate["provider"] = json!("other");
        let mut response = snapshot(&ergo);
        response["bindings"] = json!([ergo, duplicate]);
        assert!(parse(&response).is_err());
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
        for (field, value) in [
            ("provider", "amazon"),
            ("api_format", "openai_chat"),
            ("upstream_model", "global.amazon.ergo-1.0"),
        ] {
            let mut invalid = mantle.clone();
            invalid[field] = json!(value);
            assert!(parse(&invalid).is_err(), "{field}");
        }
        mantle["retention_modes"] = Value::Null;
        assert!(parse(&mantle).is_err());
    }

    #[test]
    fn runtime_binding_parser_rejects_duplicate_json_fields() {
        let payload = br#"{"schema_version":2,"network":"mainnet","revision":9,"bindings":[{"provider":"amazon","model":"ergo-1.0","endpoint":"runtime","api_format":"openai_chat","upstream_model":"global.amazon.ergo-1.0","response_model":"global.amazon.ergo-1.0","region":"us-east-2","verify_regions":["us-east-2"],"revision":7,"retention_modes":["none"],"model":"other"}]}"#;
        assert!(parse_runtime_model_bindings(payload, Network::Mainnet).is_err());
    }
}
