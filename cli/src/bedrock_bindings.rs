//! Fixed registry bindings used by Bedrock adapters and operator preflight.

use anyhow::{bail, Context, Result};
use gm_bedrock_verify::{BedrockBindingEndpoint, BedrockBindingV2, BEDROCK_BINDINGS_PATH};
use reqwest::{header::CONTENT_TYPE, Client, StatusCode};

use crate::{client::build_http_client, network::Network};

pub const BEDROCK_MANTLE_IMAGE_FEATURE: &str = "bedrock-mantle-model-bindings-v1";
/// Image feature required by the registry-admitted Bedrock Runtime adapter.
pub const BEDROCK_RUNTIME_IMAGE_FEATURE: &str = "bedrock-runtime-bindings-v1";

const MAX_BINDINGS_BODY: usize = 1024 * 1024;

/// Read Runtime bindings from the fixed registry origin for `network`.
///
/// The client validates TLS certificates and refuses redirects. This request
/// does not use a configured registry override because the worker adapter is
/// bound to the measured network's fixed registry.
///
/// # Errors
/// Returns an error when the fixed HTTPS request fails, the response is
/// malformed, or the registry names a different network.
pub async fn fetch_runtime_bindings(network: Network) -> Result<Vec<BedrockBindingV2>> {
    let client = build_http_client().context("create the fixed-registry HTTPS client")?;
    fetch_runtime_bindings_from(&client, network.default_registry_url(), network).await
}

async fn fetch_runtime_bindings_from(
    client: &Client,
    registry_origin: &str,
    network: Network,
) -> Result<Vec<BedrockBindingV2>> {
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

fn parse_runtime_bindings(
    bytes: &[u8],
    expected_network: Network,
) -> Result<Vec<BedrockBindingV2>> {
    let parsed = gm_bedrock_verify::parse_bindings_v2(bytes, expected_network.as_str())
        .map_err(anyhow::Error::msg)?;
    Ok(parsed
        .bindings
        .into_values()
        .filter(|binding| binding.endpoint == BedrockBindingEndpoint::Runtime)
        .collect())
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "fixed registry fixtures fail immediately when their declared setup changes"
)]
mod tests {
    use super::*;
    use reqwest::redirect::Policy;
    use serde_json::{json, Value};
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
    fn doctor_includes_other_runtime_formats_in_regional_modes() {
        let chat = runtime_row(
            "chat",
            "global.amazon.chat",
            &["us-east-1"],
            &["default", "none"],
        );
        let mut other = runtime_row(
            "messages",
            "us.anthropic.claude-haiku-5-5",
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
        assert_eq!(
            bindings
                .iter()
                .map(|binding| binding.api_format)
                .collect::<Vec<_>>(),
            [
                gm_bedrock_verify::BedrockApiFormat::OpenAiChat,
                gm_bedrock_verify::BedrockApiFormat::AnthropicMessages,
            ]
        );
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
        assert_eq!(bindings, Vec::<gm_bedrock_verify::BedrockBindingV2>::new());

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
