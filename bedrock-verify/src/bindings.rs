use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::{
    strict_json::parse_unique_json, valid_model_id, valid_region, valid_retention_modes,
    valid_runtime_selector, MAX_MODEL_ID_BYTES,
};

pub const MAX_MODEL_BINDINGS: usize = 1024;
pub const BEDROCK_BINDINGS_PATH: &str = "/model-bindings/bedrock/v2";
pub const BEDROCK_MANTLE_BINDINGS_PATH: &str = "/model-bindings/bedrock";
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockBindingsV2 {
    pub network: String,
    pub revision: u64,
    pub bindings: BTreeMap<String, BedrockBindingV2>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BedrockBindingEndpoint {
    Mantle,
    Runtime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BedrockApiFormat {
    AnthropicMessages,
    OpenAiChat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockBindingV2 {
    pub provider: String,
    pub model: String,
    pub endpoint: BedrockBindingEndpoint,
    pub api_format: BedrockApiFormat,
    pub upstream_model: String,
    pub response_model: String,
    pub region: String,
    pub verify_regions: Vec<String>,
    pub retention_modes: Vec<String>,
    pub revision: u64,
}

/// Per-region selectors and retention modes derived from Runtime bindings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegionVerificationInputs {
    pub selectors: Vec<String>,
    pub selector_verify_regions: BTreeMap<String, Option<BTreeSet<String>>>,
    /// Admission must reset when a selector's distinct serving-row sets change,
    /// even if their intersection stays the same.
    pub serving_region_sets: BTreeSet<(String, BTreeSet<String>)>,
    pub retention_modes: Vec<String>,
}

/// Parse the legacy Mantle snapshot into the shared binding row type.
///
/// Runtime intentionally has no v1 parser or fallback.
///
/// # Errors
/// Returns an error when the envelope or any Mantle row is invalid.
pub fn parse_bindings_v1(
    bytes: &[u8],
    expected_network: &str,
) -> std::result::Result<BedrockBindingsV2, &'static str> {
    let value =
        parse_unique_json(bytes).map_err(|_| "registry binding response is invalid JSON")?;
    let object = value
        .as_object()
        .filter(|object| {
            object_has_only_keys(
                object,
                &["schema_version", "network", "revision", "bindings"],
                &[],
            )
        })
        .ok_or("registry binding envelope has an invalid shape")?;
    if object.get("schema_version").and_then(Value::as_u64) != Some(1) {
        return Err("registry binding schema version is unsupported");
    }
    if object.get("network").and_then(Value::as_str) != Some(expected_network) {
        return Err("registry binding response is for a different network");
    }
    let revision = object
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|revision| *revision <= MAX_SAFE_INTEGER)
        .ok_or("registry binding revision is invalid")?;
    let rows = object
        .get("bindings")
        .and_then(Value::as_array)
        .filter(|rows| rows.len() <= MAX_MODEL_BINDINGS)
        .ok_or("registry binding list is invalid")?;

    let mut bindings = BTreeMap::new();
    for value in rows {
        let required = [
            "provider",
            "model",
            "upstream_model",
            "response_model",
            "revision",
        ];
        let row = value
            .as_object()
            .filter(|row| object_has_only_keys(row, &required, &[]))
            .ok_or("registry model binding has an invalid shape")?;
        let provider = string_field(row, "provider")?;
        if provider != "anthropic" {
            return Err("registry model binding has an invalid provider");
        }
        let model = string_field(row, "model")?;
        if !valid_model_id(model) {
            return Err("registry model binding has an invalid canonical model");
        }
        let upstream_model = string_field(row, "upstream_model")?;
        if !valid_mantle_selector(upstream_model) {
            return Err("registry model binding has an invalid Bedrock selector");
        }
        let response_model = string_field(row, "response_model")?;
        if !valid_model_id(response_model) {
            return Err("registry model binding has an invalid response identity");
        }
        let binding_revision = row
            .get("revision")
            .and_then(Value::as_u64)
            .filter(|binding_revision| {
                *binding_revision > 0
                    && *binding_revision <= MAX_SAFE_INTEGER
                    && *binding_revision <= revision
            })
            .ok_or("registry model binding has an invalid revision")?;

        let binding = BedrockBindingV2 {
            provider: provider.to_owned(),
            model: model.to_owned(),
            endpoint: BedrockBindingEndpoint::Mantle,
            api_format: BedrockApiFormat::AnthropicMessages,
            upstream_model: upstream_model.to_owned(),
            response_model: response_model.to_owned(),
            region: "us-east-1".to_owned(),
            verify_regions: vec!["us-east-1".to_owned()],
            retention_modes: Vec::new(),
            revision: binding_revision,
        };
        if bindings.insert(model.to_owned(), binding).is_some() {
            return Err("registry model bindings contain a duplicate canonical model");
        }
    }

    Ok(BedrockBindingsV2 {
        network: expected_network.to_owned(),
        revision,
        bindings,
    })
}

impl RegionVerificationInputs {
    #[must_use]
    pub fn retention_mode_refs(&self) -> Vec<&str> {
        self.retention_modes.iter().map(String::as_str).collect()
    }
}

#[derive(Default)]
struct RegionVerificationAccumulator {
    selectors: BTreeSet<String>,
    selector_verify_regions: BTreeMap<String, Option<BTreeSet<String>>>,
    serving_region_sets: BTreeSet<(String, BTreeSet<String>)>,
    retention_modes: Option<BTreeSet<String>>,
}

/// Derive each region's selector set and shared retention modes.
///
/// # Errors
/// Returns an error if any region has no shared retention mode.
pub fn runtime_verification_inputs<'a>(
    bindings: impl Iterator<Item = &'a BedrockBindingV2>,
) -> Result<BTreeMap<String, RegionVerificationInputs>, &'static str> {
    let mut inputs = BTreeMap::<String, RegionVerificationAccumulator>::new();
    for binding in bindings.filter(|binding| binding.endpoint == BedrockBindingEndpoint::Runtime) {
        for region in &binding.verify_regions {
            let input = inputs.entry(region.clone()).or_default();
            input.selectors.insert(binding.upstream_model.clone());
            let allowed_regions = input
                .selector_verify_regions
                .entry(binding.upstream_model.clone())
                .or_default();
            if region == &binding.region {
                let regions = binding
                    .verify_regions
                    .iter()
                    .cloned()
                    .collect::<BTreeSet<_>>();
                input
                    .serving_region_sets
                    .insert((binding.upstream_model.clone(), regions.clone()));
                match allowed_regions {
                    Some(current) => current.retain(|region| regions.contains(region)),
                    None => *allowed_regions = Some(regions),
                }
            }
            match &mut input.retention_modes {
                Some(modes) => {
                    modes.retain(|mode| binding.retention_modes.contains(mode));
                }
                None => {
                    input.retention_modes = Some(binding.retention_modes.iter().cloned().collect());
                }
            }
        }
    }
    inputs
        .into_iter()
        .map(|(region, input)| {
            let modes = input.retention_modes.unwrap_or_default();
            if modes.is_empty() {
                return Err("Runtime binding verification region has no shared retention mode");
            }
            Ok((
                region,
                RegionVerificationInputs {
                    selectors: input.selectors.into_iter().collect(),
                    selector_verify_regions: input.selector_verify_regions,
                    serving_region_sets: input.serving_region_sets,
                    retention_modes: modes.into_iter().collect(),
                },
            ))
        })
        .collect()
}

/// Parse the v2 registry envelope and every binding row with one shared contract.
///
/// # Errors
/// Returns a static error when the JSON shape, row values, or endpoint format
/// combination does not match the v2 bindings contract.
pub fn parse_bindings_v2(
    bytes: &[u8],
    expected_network: &str,
) -> std::result::Result<BedrockBindingsV2, &'static str> {
    let value =
        parse_unique_json(bytes).map_err(|_| "registry binding response is invalid JSON")?;
    let object = value
        .as_object()
        .filter(|object| {
            object_has_only_keys(
                object,
                &["schema_version", "network", "revision", "bindings"],
                &[],
            )
        })
        .ok_or("registry binding envelope has an invalid shape")?;
    if object.get("schema_version").and_then(Value::as_u64) != Some(2) {
        return Err("registry binding schema version is unsupported");
    }
    if object.get("network").and_then(Value::as_str) != Some(expected_network) {
        return Err("registry binding response is for a different network");
    }
    let revision = object
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|revision| *revision <= MAX_SAFE_INTEGER)
        .ok_or("registry binding revision is invalid")?;
    let rows = object
        .get("bindings")
        .and_then(Value::as_array)
        .filter(|rows| rows.len() <= MAX_MODEL_BINDINGS)
        .ok_or("registry binding list is invalid")?;

    let mut bindings = BTreeMap::new();
    for row in rows {
        let binding = parse_row(row, revision)?;
        if bindings.insert(binding.model.clone(), binding).is_some() {
            return Err("registry Bedrock bindings contain a duplicate canonical model");
        }
    }

    Ok(BedrockBindingsV2 {
        network: expected_network.to_owned(),
        revision,
        bindings,
    })
}

fn parse_row(
    value: &Value,
    snapshot_revision: u64,
) -> std::result::Result<BedrockBindingV2, &'static str> {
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
    let row = value
        .as_object()
        .filter(|row| object_has_only_keys(row, &required, &["retention_modes"]))
        .ok_or("registry Bedrock binding has an invalid shape")?;
    let provider = string_field(row, "provider")?;
    if provider.len() > 20 || !valid_model_id(provider) {
        return Err("registry Bedrock binding has an invalid provider");
    }
    let model = string_field(row, "model")?;
    if !valid_model_id(model) {
        return Err("registry Bedrock binding has an invalid canonical model");
    }
    let endpoint = parse_endpoint(row.get("endpoint"))?;
    let api_format = parse_api_format(row.get("api_format"))?;
    let upstream_model = string_field(row, "upstream_model")?;
    let response_model = string_field(row, "response_model")?;
    let region = string_field(row, "region")?;
    let revision = row
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|revision| *revision > 0 && *revision <= snapshot_revision)
        .ok_or("registry Bedrock binding has an invalid revision")?;

    if !valid_model_id(response_model) || !valid_region(region) {
        return Err("registry Bedrock binding has an invalid response model or region");
    }
    let verify_regions = parse_verify_regions(row.get("verify_regions"), region)?;
    validate_endpoint_format(provider, endpoint, api_format, region)?;
    let retention_modes = match endpoint {
        BedrockBindingEndpoint::Runtime => {
            if !valid_runtime_selector(upstream_model) {
                return Err("registry Runtime binding has an invalid selector");
            }
            let modes = parse_retention_modes(row.get("retention_modes"))?;
            if modes != ["aws_review"]
                && [model, upstream_model, response_model]
                    .into_iter()
                    .any(is_fable_five)
            {
                return Err("registry Runtime binding requires aws_review");
            }
            modes
        }
        BedrockBindingEndpoint::Mantle => {
            if verify_regions != ["us-east-1"] {
                return Err("registry Mantle binding requires only us-east-1");
            }
            if !valid_mantle_selector(upstream_model) {
                return Err("registry Mantle binding has an invalid selector");
            }
            if row.contains_key("retention_modes") {
                return Err("registry Mantle binding must not include retention_modes");
            }
            Vec::new()
        }
    };

    Ok(BedrockBindingV2 {
        provider: provider.to_owned(),
        model: model.to_owned(),
        endpoint,
        api_format,
        upstream_model: upstream_model.to_owned(),
        response_model: response_model.to_owned(),
        region: region.to_owned(),
        verify_regions,
        retention_modes,
        revision,
    })
}

fn is_fable_five(id: &str) -> bool {
    id.split('.').any(|part| {
        part.strip_prefix("claude-fable-5")
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(['-', ':']))
    })
}

fn validate_endpoint_format(
    provider: &str,
    endpoint: BedrockBindingEndpoint,
    api_format: BedrockApiFormat,
    region: &str,
) -> std::result::Result<(), &'static str> {
    match (provider, endpoint, api_format) {
        ("anthropic", BedrockBindingEndpoint::Mantle, BedrockApiFormat::AnthropicMessages)
            if region == "us-east-1" =>
        {
            Ok(())
        }
        ("anthropic", BedrockBindingEndpoint::Runtime, BedrockApiFormat::AnthropicMessages) => {
            Ok(())
        }
        (provider, BedrockBindingEndpoint::Runtime, BedrockApiFormat::OpenAiChat)
            if provider != "anthropic" =>
        {
            Ok(())
        }
        _ => Err("registry Bedrock binding provider, endpoint, and API format do not match"),
    }
}

fn parse_endpoint(
    value: Option<&Value>,
) -> std::result::Result<BedrockBindingEndpoint, &'static str> {
    match value.and_then(Value::as_str) {
        Some("mantle") => Ok(BedrockBindingEndpoint::Mantle),
        Some("runtime") => Ok(BedrockBindingEndpoint::Runtime),
        _ => Err("registry Bedrock binding has an invalid endpoint"),
    }
}

fn parse_api_format(value: Option<&Value>) -> std::result::Result<BedrockApiFormat, &'static str> {
    match value.and_then(Value::as_str) {
        Some("anthropic_messages") => Ok(BedrockApiFormat::AnthropicMessages),
        Some("openai_chat") => Ok(BedrockApiFormat::OpenAiChat),
        _ => Err("registry Bedrock binding has an invalid API format"),
    }
}

fn parse_retention_modes(value: Option<&Value>) -> std::result::Result<Vec<String>, &'static str> {
    let modes = value
        .and_then(Value::as_array)
        .ok_or("registry Runtime binding has invalid retention_modes")?;
    let modes = modes
        .iter()
        .map(|mode| {
            mode.as_str()
                .map(str::to_owned)
                .ok_or("registry Runtime binding has an unknown retention mode")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if !valid_retention_modes(&modes) {
        return Err("registry Runtime binding has invalid retention_modes");
    }
    Ok(modes)
}

fn parse_verify_regions(
    value: Option<&Value>,
    inference_region: &str,
) -> std::result::Result<Vec<String>, &'static str> {
    let regions = value
        .and_then(Value::as_array)
        .filter(|regions| (1..=8).contains(&regions.len()))
        .ok_or("registry Bedrock binding has an invalid verification region list")?;
    let mut seen = BTreeSet::new();
    let mut validated = Vec::with_capacity(regions.len());
    for region in regions {
        let region = region
            .as_str()
            .filter(|region| valid_region(region))
            .ok_or("registry Bedrock binding has an invalid verification region")?;
        if !seen.insert(region) {
            return Err("registry Bedrock binding repeats a verification region");
        }
        validated.push(region.to_owned());
    }
    if !seen.contains(inference_region) {
        return Err("registry Bedrock binding omits its inference region");
    }
    Ok(validated)
}

fn string_field<'a>(
    row: &'a Map<String, Value>,
    name: &str,
) -> std::result::Result<&'a str, &'static str> {
    row.get(name)
        .and_then(Value::as_str)
        .ok_or("registry Bedrock binding has an invalid field")
}

#[must_use]
fn object_has_only_keys(object: &Map<String, Value>, required: &[&str], optional: &[&str]) -> bool {
    object
        .keys()
        .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()))
        && required.iter().all(|key| object.contains_key(*key))
}

fn valid_mantle_selector(value: &str) -> bool {
    value.strip_prefix("anthropic.").is_some_and(valid_model_id)
        && value.len() <= MAX_MODEL_ID_BYTES
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "fixed parser fixtures must fail hard when a contract assumption changes"
)]
mod tests {
    use serde_json::json;

    use super::*;

    fn row(provider: &str, endpoint: &str, api_format: &str) -> Value {
        let mut row = json!({
            "provider": provider,
            "model": "claude-haiku-5-5",
            "endpoint": endpoint,
            "api_format": api_format,
            "upstream_model": if endpoint == "mantle" { "anthropic.claude-haiku-5-5" } else { "us.anthropic.claude-haiku-5-5" },
            "response_model": "us.anthropic.claude-haiku-5-5",
            "region": "us-east-1",
            "verify_regions": ["us-east-1"],
            "revision": 4,
        });
        if endpoint == "runtime" {
            row["retention_modes"] = json!(["aws_review"]);
        }
        row
    }

    fn envelope(bindings: &[Value]) -> Value {
        json!({
            "schema_version": 2,
            "network": "mainnet",
            "revision": 9,
            "bindings": bindings,
        })
    }

    fn runtime_binding(
        model: &str,
        upstream_model: &str,
        verify_regions: &[&str],
        retention_modes: &[&str],
    ) -> BedrockBindingV2 {
        BedrockBindingV2 {
            provider: "amazon".to_owned(),
            model: model.to_owned(),
            endpoint: BedrockBindingEndpoint::Runtime,
            api_format: BedrockApiFormat::OpenAiChat,
            upstream_model: upstream_model.to_owned(),
            response_model: format!("raw-{model}"),
            region: verify_regions[0].to_owned(),
            verify_regions: verify_regions
                .iter()
                .map(|region| (*region).to_owned())
                .collect(),
            retention_modes: retention_modes
                .iter()
                .map(|mode| (*mode).to_owned())
                .collect(),
            revision: 1,
        }
    }

    #[test]
    fn parses_runtime_anthropic_messages_with_aws_review() {
        let parsed = parse_bindings_v2(
            envelope(&[row("anthropic", "runtime", "anthropic_messages")])
                .to_string()
                .as_bytes(),
            "mainnet",
        )
        .expect("runtime Anthropic row");
        let binding = &parsed.bindings["claude-haiku-5-5"];
        assert_eq!(binding.endpoint, BedrockBindingEndpoint::Runtime);
        assert_eq!(binding.api_format, BedrockApiFormat::AnthropicMessages);
        assert_eq!(binding.retention_modes, ["aws_review"]);
    }

    #[test]
    fn endpoint_and_api_format_have_one_shared_compatibility_rule() {
        for (provider, endpoint, format) in [
            ("amazon", "runtime", "anthropic_messages"),
            ("anthropic", "runtime", "openai_chat"),
            ("anthropic", "mantle", "openai_chat"),
        ] {
            let input = envelope(&[row(provider, endpoint, format)]);
            assert!(parse_bindings_v2(input.to_string().as_bytes(), "mainnet").is_err());
        }
    }

    #[test]
    fn runtime_fable_five_requires_the_review_mode_even_under_an_alias() {
        for (field, id) in [
            ("model", "claude-fable-5"),
            ("model", "claude-fable-5-1"),
            ("upstream_model", "us.anthropic.claude-fable-5-2-v1:0"),
            ("response_model", "anthropic.claude-fable-5.3"),
        ] {
            let mut binding = row("anthropic", "runtime", "anthropic_messages");
            binding[field] = json!(id);
            let parse = |row: &Value| {
                parse_bindings_v2(
                    envelope(std::slice::from_ref(row)).to_string().as_bytes(),
                    "mainnet",
                )
            };
            assert!(parse(&binding).is_ok());
            for modes in [json!(["none"]), json!(["aws_review", "default"])] {
                binding["retention_modes"] = modes;
                assert!(parse(&binding).is_err(), "{field} = {id}");
            }
        }
        let mut other = row("anthropic", "runtime", "anthropic_messages");
        other["model"] = json!("claude-fable-50");
        other["retention_modes"] = json!(["none"]);
        assert!(parse_bindings_v2(envelope(&[other]).to_string().as_bytes(), "mainnet").is_ok());
    }

    #[test]
    fn retention_modes_accept_only_sorted_unique_supported_values() {
        for modes in [
            json!(["aws_review"]),
            json!(["aws_review", "default", "none"]),
            json!(["default", "none"]),
            json!(["none"]),
        ] {
            let mut input = envelope(&[row("anthropic", "runtime", "anthropic_messages")]);
            input["bindings"][0]["retention_modes"] = modes;
            assert!(parse_bindings_v2(input.to_string().as_bytes(), "mainnet").is_ok());
        }
        for modes in [
            json!([]),
            json!(["default", "aws_review"]),
            json!(["none", "none"]),
            json!(["unknown"]),
        ] {
            let mut input = envelope(&[row("anthropic", "runtime", "anthropic_messages")]);
            input["bindings"][0]["retention_modes"] = modes;
            assert!(parse_bindings_v2(input.to_string().as_bytes(), "mainnet").is_err());
        }
    }

    #[test]
    fn runtime_verification_inputs_intersect_modes_per_region() {
        let bindings = [
            runtime_binding(
                "sample-model",
                "global.amazon.sample-a",
                &["us-east-1", "eu-west-1"],
                &["default", "none"],
            ),
            runtime_binding(
                "second-model",
                "global.amazon.sample-b",
                &["us-east-1"],
                &["default"],
            ),
            runtime_binding(
                "third-model",
                "global.amazon.sample-a",
                &["us-east-1", "us-west-2"],
                &["default"],
            ),
        ];

        let initial = runtime_verification_inputs(bindings[..2].iter()).expect("shared modes");
        assert_eq!(
            initial["us-east-1"].selector_verify_regions["global.amazon.sample-a"],
            Some(BTreeSet::from([
                "eu-west-1".to_owned(),
                "us-east-1".to_owned()
            ]))
        );
        let inputs = runtime_verification_inputs(bindings.iter()).expect("shared modes");
        assert_eq!(inputs["us-east-1"].retention_modes, ["default"]);
        assert_eq!(
            inputs["us-east-1"].selectors,
            ["global.amazon.sample-a", "global.amazon.sample-b"]
        );
        assert_eq!(inputs["eu-west-1"].retention_modes, ["default", "none"]);
        assert_eq!(inputs["eu-west-1"].selectors, ["global.amazon.sample-a"]);
        assert_eq!(
            inputs["us-east-1"].selector_verify_regions["global.amazon.sample-a"],
            Some(BTreeSet::from(["us-east-1".to_owned()]))
        );
        assert_eq!(
            inputs["eu-west-1"].selector_verify_regions["global.amazon.sample-a"],
            None
        );
    }

    #[test]
    fn runtime_verification_inputs_reject_an_empty_intersection() {
        let bindings = [
            runtime_binding("first", "global.amazon.first", &["us-east-1"], &["default"]),
            runtime_binding("second", "global.amazon.second", &["us-east-1"], &["none"]),
        ];

        assert!(runtime_verification_inputs(bindings.iter()).is_err());
    }

    #[test]
    fn v2_parser_rejects_duplicate_and_unknown_fields() {
        let duplicate =
            br#"{"schema_version":2,"network":"mainnet","revision":9,"bindings":[],"bindings":[]}"#;
        assert!(parse_bindings_v2(duplicate, "mainnet").is_err());
        let mut input = envelope(&[row("anthropic", "runtime", "anthropic_messages")]);
        input["bindings"][0]["extra"] = json!(true);
        assert!(parse_bindings_v2(input.to_string().as_bytes(), "mainnet").is_err());
    }

    #[test]
    fn v1_mantle_rows_map_to_shared_bindings_without_runtime_fallback() {
        let input = json!({
            "schema_version": 1,
            "network": "mainnet",
            "revision": 9,
            "bindings": [{
                "provider": "anthropic",
                "model": "claude-haiku-5-5",
                "upstream_model": "anthropic.claude-haiku-5-5",
                "response_model": "raw-claude-haiku-5-5",
                "revision": 4,
            }],
        });
        let parsed =
            parse_bindings_v1(input.to_string().as_bytes(), "mainnet").expect("v1 Mantle bindings");
        let binding = &parsed.bindings["claude-haiku-5-5"];
        assert_eq!(binding.endpoint, BedrockBindingEndpoint::Mantle);
        assert_eq!(binding.api_format, BedrockApiFormat::AnthropicMessages);
        assert_eq!(binding.region, "us-east-1");
        assert_eq!(binding.verify_regions, ["us-east-1"]);
        assert_eq!(binding.retention_modes, Vec::<String>::new());
        assert!(runtime_verification_inputs(parsed.bindings.values())
            .is_ok_and(|inputs| inputs.is_empty()));

        let runtime = envelope(&[row("amazon", "runtime", "openai_chat")]);
        assert!(parse_bindings_v1(runtime.to_string().as_bytes(), "mainnet").is_err());
    }
}
