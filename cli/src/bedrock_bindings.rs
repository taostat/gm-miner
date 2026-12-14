//! Fixed registry bindings used by Bedrock adapters and operator preflight.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context, Result};
use gm_bedrock_verify::{
    strict_json::parse_unique_json, valid_model_id, valid_region, valid_runtime_retention_modes,
    valid_runtime_selector, MAX_MODEL_ID_BYTES,
};
use reqwest::{header::CONTENT_TYPE, Client, StatusCode};
use serde_json::Value;

use crate::{client::build_http_client, network::Network};

pub const BEDROCK_MANTLE_IMAGE_FEATURE: &str = "bedrock-mantle-model-bindings-v1";
/// Image feature required by the registry-admitted Bedrock Runtime adapter.
pub const BEDROCK_RUNTIME_IMAGE_FEATURE: &str = "bedrock-runtime-bindings-v1";

const BEDROCK_BINDINGS_PATH: &str = "/model-bindings/bedrock/v2";
const MAX_BINDINGS_BODY: usize = 1024 * 1024;
const MAX_MODEL_BINDINGS: usize = 1024;

/// One validated Bedrock Runtime binding from the selected registry snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeBinding {
    /// Only Amazon Chat Completions bindings have an inference probe here.
    pub amazon_chat: bool,
    /// Canonical registry model ID.
    pub model: String,
    /// AWS inference-profile selector used by the Runtime endpoint.
    pub upstream_model: String,
    /// Raw response model identity expected from Bedrock.
    pub response_model: String,
    /// Inference region for the binding.
    pub region: String,
    /// Regions whose account state is checked before serving the binding.
    pub verify_regions: Vec<String>,
    /// Registry-authorized account retention modes.
    pub retention_modes: Vec<String>,
}

/// Per-region verifier inputs derived from all bindings that verify that region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionVerificationInputs {
    /// Sorted unique AWS inference-profile selectors.
    pub selectors: Vec<String>,
    /// Sorted intersection of binding retention modes.
    pub retention_modes: Vec<String>,
}

/// Read Runtime bindings from the fixed registry origin for `network`.
///
/// The client validates TLS certificates and refuses redirects. This request
/// does not use a configured registry override because the worker adapter is
/// bound to the measured network's fixed registry.
///
/// # Errors
/// Returns an error when the fixed HTTPS request fails, the response is
/// malformed, or the registry names a different network.
pub async fn fetch_runtime_bindings(network: Network) -> Result<Vec<RuntimeBinding>> {
    let client = build_http_client().context("create the fixed-registry HTTPS client")?;
    fetch_runtime_bindings_from(&client, network.default_registry_url(), network).await
}

async fn fetch_runtime_bindings_from(
    client: &Client,
    registry_origin: &str,
    network: Network,
) -> Result<Vec<RuntimeBinding>> {
    let url = format!("{registry_origin}{BEDROCK_BINDINGS_PATH}");
    let mut response = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if response.status() != StatusCode::OK {
        bail!("GET {url} returned HTTP {}", response.status());
    }
    if !response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    {
        bail!("GET {url} did not return application/json");
    }
    let mut body = Vec::new();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_BINDINGS_BODY as u64)
    {
        bail!("GET {url} exceeded the binding response size limit");
    }
    while let Some(chunk) = response
        .chunk()
        .await
        .context("read binding response body")?
    {
        if body.len().saturating_add(chunk.len()) > MAX_BINDINGS_BODY {
            bail!("GET {url} exceeded the binding response size limit");
        }
        body.extend_from_slice(&chunk);
    }
    parse_runtime_bindings(&body, network)
}

#[expect(
    clippy::too_many_lines,
    reason = "one parser applies the fixed v2 envelope and row contract before exposing modes"
)]
fn parse_runtime_bindings(bytes: &[u8], expected_network: Network) -> Result<Vec<RuntimeBinding>> {
    let value = parse_unique_json(bytes).context("parse registry binding JSON")?;
    let envelope = value
        .as_object()
        .filter(|object| {
            object.len() == 4
                && ["schema_version", "network", "revision", "bindings"]
                    .iter()
                    .all(|key| object.contains_key(*key))
        })
        .context("registry binding envelope has an invalid shape")?;
    if envelope.get("schema_version").and_then(Value::as_u64) != Some(2) {
        bail!("registry binding schema version is unsupported");
    }
    if envelope.get("network").and_then(Value::as_str) != Some(expected_network.as_str()) {
        bail!("registry binding response is for a different network");
    }
    let revision = envelope
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|value| *value <= 9_007_199_254_740_991)
        .context("registry binding revision is invalid")?;
    let rows = envelope
        .get("bindings")
        .and_then(Value::as_array)
        .filter(|rows| rows.len() <= MAX_MODEL_BINDINGS)
        .context("registry binding list is invalid")?;
    let mut seen_models = BTreeSet::new();
    let mut runtime_bindings = Vec::new();
    for row in rows {
        let object = row
            .as_object()
            .context("registry binding row is not an object")?;
        let allowed = [
            "provider",
            "model",
            "endpoint",
            "api_format",
            "upstream_model",
            "response_model",
            "region",
            "verify_regions",
            "revision",
            "retention_modes",
        ];
        let required = [
            "provider",
            "model",
            "endpoint",
            "api_format",
            "upstream_model",
            "response_model",
            "region",
            "verify_regions",
            "revision",
        ];
        if object.keys().any(|key| !allowed.contains(&key.as_str()))
            || required.iter().any(|key| !object.contains_key(*key))
        {
            bail!("registry binding row has an invalid shape");
        }
        let provider = string_field(object, "provider")?;
        if provider.len() > 20 || !valid_model_id(provider) {
            bail!("registry binding provider is invalid");
        }
        let model = string_field(object, "model")?;
        if !valid_model_id(model) || !seen_models.insert(model.to_owned()) {
            bail!("registry binding model is invalid or duplicated");
        }
        let endpoint = string_field(object, "endpoint")?;
        let api_format = string_field(object, "api_format")?;
        let upstream_model = string_field(object, "upstream_model")?;
        let response_model = string_field(object, "response_model")?;
        let region = string_field(object, "region")?;
        let row_revision = object
            .get("revision")
            .and_then(Value::as_u64)
            .filter(|value| *value > 0 && *value <= revision)
            .context("registry binding row revision is invalid")?;
        let _ = row_revision;
        if !valid_model_id(response_model) || !valid_region(region) {
            bail!("registry binding response model or region is invalid");
        }
        let verify_regions = parse_verify_regions(object.get("verify_regions"), region)?;
        match endpoint {
            "runtime" => {
                if !matches!(api_format, "openai_chat" | "anthropic_messages")
                    || !valid_runtime_selector(upstream_model)
                {
                    bail!("registry Runtime binding does not meet the Runtime contract");
                }
                let retention_modes = parse_retention_modes(object.get("retention_modes"))?;
                runtime_bindings.push(RuntimeBinding {
                    amazon_chat: provider == "amazon" && api_format == "openai_chat",
                    model: model.to_owned(),
                    upstream_model: upstream_model.to_owned(),
                    response_model: response_model.to_owned(),
                    region: region.to_owned(),
                    verify_regions,
                    retention_modes,
                });
            }
            "mantle" => {
                if provider != "anthropic"
                    || api_format != "anthropic_messages"
                    || region != "us-east-1"
                    || object.contains_key("retention_modes")
                    || !valid_mantle_selector(upstream_model)
                {
                    bail!("registry Mantle binding does not meet the Mantle contract");
                }
            }
            _ => bail!("registry binding endpoint is invalid"),
        }
    }
    Ok(runtime_bindings)
}

fn string_field<'a>(object: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("registry binding field {key} is invalid"))
}

fn parse_verify_regions(value: Option<&Value>, inference_region: &str) -> Result<Vec<String>> {
    let values = value
        .and_then(Value::as_array)
        .filter(|values| (1..=8).contains(&values.len()))
        .context("registry binding verification region list is invalid")?;
    let mut seen = BTreeSet::new();
    let mut regions = Vec::with_capacity(values.len());
    for value in values {
        let region = value
            .as_str()
            .filter(|region| valid_region(region))
            .context("registry binding verification region is invalid")?;
        if !seen.insert(region.to_owned()) {
            bail!("registry binding repeats a verification region");
        }
        regions.push(region.to_owned());
    }
    if !seen.contains(inference_region) {
        bail!("registry binding omits its inference region from verify_regions");
    }
    Ok(regions)
}

fn parse_retention_modes(value: Option<&Value>) -> Result<Vec<String>> {
    let values = value
        .and_then(Value::as_array)
        .filter(|values| (1..=2).contains(&values.len()))
        .context("registry Runtime binding retention_modes is invalid")?;
    let mut modes = Vec::with_capacity(values.len());
    for value in values {
        modes.push(
            value
                .as_str()
                .context("registry Runtime binding retention mode is invalid")?
                .to_owned(),
        );
    }
    if !valid_runtime_retention_modes(&modes) {
        bail!("registry Runtime binding retention_modes is invalid");
    }
    Ok(modes)
}

fn valid_mantle_selector(value: &str) -> bool {
    let Some(suffix) = value.strip_prefix("anthropic.") else {
        return false;
    };
    !suffix.is_empty()
        && value.len() <= MAX_MODEL_ID_BYTES
        && suffix
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
}

/// Build the per-region selectors and retention-mode intersections enforced by the adapter.
#[must_use]
pub fn verification_inputs(
    bindings: &[RuntimeBinding],
) -> BTreeMap<String, RegionVerificationInputs> {
    let mut inputs = BTreeMap::<String, (BTreeSet<String>, BTreeSet<String>, bool)>::new();
    for binding in bindings {
        for region in &binding.verify_regions {
            let (selectors, modes, has_binding) = inputs.entry(region.clone()).or_default();
            selectors.insert(binding.upstream_model.clone());
            if *has_binding {
                modes.retain(|mode| binding.retention_modes.contains(mode));
            } else {
                modes.extend(binding.retention_modes.iter().cloned());
                *has_binding = true;
            }
        }
    }
    inputs
        .into_iter()
        .map(|(region, (selectors, modes, _))| {
            (
                region,
                RegionVerificationInputs {
                    selectors: selectors.into_iter().collect(),
                    retention_modes: modes.into_iter().collect(),
                },
            )
        })
        .collect()
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "fixed registry fixtures fail immediately when their declared setup changes"
)]
mod tests {
    use super::*;
    use reqwest::redirect::Policy;
    use serde_json::json;
    use wiremock::{matchers::method, matchers::path, Mock, MockServer, ResponseTemplate};

    fn runtime_row(
        model: &str,
        upstream_model: &str,
        verify_regions: &[&str],
        retention_modes: &[&str],
    ) -> Value {
        json!({
            "provider": "amazon",
            "model": model,
            "endpoint": "runtime",
            "api_format": "openai_chat",
            "upstream_model": upstream_model,
            "response_model": "raw-bedrock-model",
            "region": verify_regions[0],
            "verify_regions": verify_regions,
            "revision": 1,
            "retention_modes": retention_modes,
        })
    }

    fn payload(network: &str, bindings: &[Value]) -> Value {
        json!({
            "schema_version": 2,
            "network": network,
            "revision": 1,
            "bindings": bindings,
        })
    }

    #[test]
    fn doctor_inputs_intersect_registry_modes_for_each_verification_region() {
        let bindings = parse_runtime_bindings(
            payload(
                "mainnet",
                &[
                    runtime_row(
                        "sample-model",
                        "global.amazon.sample-a",
                        &["us-east-1", "eu-west-1"],
                        &["default", "none"],
                    ),
                    runtime_row(
                        "second-model",
                        "global.amazon.sample-b",
                        &["us-east-1"],
                        &["default"],
                    ),
                ],
            )
            .to_string()
            .as_bytes(),
            Network::Mainnet,
        )
        .expect("valid network-selected v2 bindings");

        let inputs = verification_inputs(&bindings);
        assert_eq!(inputs["us-east-1"].retention_modes, ["default"]);
        assert_eq!(
            inputs["us-east-1"].selectors,
            ["global.amazon.sample-a", "global.amazon.sample-b"]
        );
        assert_eq!(inputs["eu-west-1"].retention_modes, ["default", "none"]);
        assert_eq!(inputs["eu-west-1"].selectors, ["global.amazon.sample-a"]);
    }

    #[test]
    fn doctor_includes_other_runtime_formats_in_regional_modes() {
        let chat = runtime_row(
            "chat",
            "global.amazon.chat",
            &["us-east-1"],
            &["default", "none"],
        );
        let mut other = runtime_row(
            "messages",
            "global.anthropic.messages",
            &["us-east-1"],
            &["none"],
        );
        other["provider"] = json!("anthropic");
        other["api_format"] = json!("anthropic_messages");
        let bindings = parse_runtime_bindings(
            payload("mainnet", &[chat, other]).to_string().as_bytes(),
            Network::Mainnet,
        )
        .expect("mixed Runtime snapshot");
        let inputs = verification_inputs(&bindings);
        assert_eq!(inputs["us-east-1"].retention_modes, ["none"]);
        assert_eq!(inputs["us-east-1"].selectors.len(), 2);
        assert!(bindings[0].amazon_chat);
        assert!(!bindings[1].amazon_chat);
    }

    #[test]
    fn doctor_rejects_duplicate_registry_fields() {
        let row = runtime_row("chat", "global.amazon.chat", &["us-east-1"], &["none"]);
        let body = payload("mainnet", &[row]).to_string();
        for (field, value) in [("revision", "2"), ("retention_modes", r#"["default"]"#)] {
            let duplicate = body.replacen(
                &format!(r#""{field}":"#),
                &format!(r#""{field}":{value},"{field}":"#),
                1,
            );
            assert!(
                parse_runtime_bindings(duplicate.as_bytes(), Network::Mainnet).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn empty_registry_mode_intersection_is_reported_without_a_fallback() {
        let bindings = vec![
            RuntimeBinding {
                amazon_chat: true,
                model: "first".to_owned(),
                upstream_model: "global.amazon.first".to_owned(),
                response_model: "first-raw".to_owned(),
                region: "us-east-1".to_owned(),
                verify_regions: vec!["us-east-1".to_owned()],
                retention_modes: vec!["default".to_owned()],
            },
            RuntimeBinding {
                amazon_chat: true,
                model: "second".to_owned(),
                upstream_model: "global.amazon.second".to_owned(),
                response_model: "second-raw".to_owned(),
                region: "us-east-1".to_owned(),
                verify_regions: vec!["us-east-1".to_owned()],
                retention_modes: vec!["none".to_owned()],
            },
        ];
        assert_eq!(
            verification_inputs(&bindings)["us-east-1"].retention_modes,
            Vec::<String>::new()
        );
    }

    #[tokio::test]
    async fn fixed_fetch_uses_v2_path_and_rejects_a_different_network() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(BEDROCK_BINDINGS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(payload("testnet", &[])))
            .expect(1)
            .mount(&server)
            .await;
        let client = Client::builder()
            .redirect(Policy::none())
            .build()
            .expect("test client");
        let bindings = fetch_runtime_bindings_from(&client, &server.uri(), Network::Testnet)
            .await
            .expect("testnet response matches selected network");
        assert_eq!(bindings, Vec::<RuntimeBinding>::new());

        let error = parse_runtime_bindings(
            payload("mainnet", &[]).to_string().as_bytes(),
            Network::Testnet,
        )
        .expect_err("other network response rejected");
        assert!(error.to_string().contains("different network"));
    }

    #[test]
    fn doctor_parser_rejects_malformed_unrelated_rows_like_the_adapter() {
        let mantle = json!({
            "provider": "anthropic",
            "model": "sample-mantle",
            "endpoint": "mantle",
            "api_format": "anthropic_messages",
            "upstream_model": "invalid-selector",
            "response_model": "raw-model",
            "region": "us-east-1",
            "verify_regions": ["us-east-1"],
            "revision": 1,
        });
        let error = parse_runtime_bindings(
            payload("mainnet", &[mantle]).to_string().as_bytes(),
            Network::Mainnet,
        )
        .expect_err("an invalid Mantle row invalidates the whole snapshot");
        assert!(error.to_string().contains("Mantle"));
    }
}
