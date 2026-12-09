use std::collections::BTreeMap;

use anyhow::{bail, Result};
use serde_json::{Map, Value};

use crate::arm::{ArmDeploymentList, ANTHROPIC_MODEL_FORMAT, RAI_POLICY_API_VERSION};

pub(crate) fn is_canonical_rai_policy_name(name: &str) -> bool {
    !name.is_empty() && name.trim() == name
}

/// Split a deployment list into the deployments Azure's RAI content filter
/// actually governs, and the Anthropic-format ones it does not.
///
/// One `AIServices` account can hold GPT *and* Claude deployments — the same
/// account can back `OPENAI_UPSTREAM=azure` and `ANTHROPIC_UPSTREAM=foundry` at
/// once. Azure's RAI filter is not in Claude's request path, and Microsoft's own
/// Claude templates still set `raiPolicyName` to a synchronous default, so
/// judging an Anthropic-format deployment by its RAI mode would fail a
/// perfectly good account.
///
/// `format` is a free-form string in the ARM schema, so only the exactly-known
/// Anthropic value is skipped: a format we do not recognise might be governed by
/// the filter, and is still checked.
pub(crate) fn split_azure_governed_deployments(
    all: ArmDeploymentList,
) -> (ArmDeploymentList, usize) {
    let (skipped, governed): (Vec<_>, Vec<_>) = all.value.into_iter().partition(|deployment| {
        deployment.properties.model.format.as_deref() == Some(ANTHROPIC_MODEL_FORMAT)
    });
    (
        ArmDeploymentList {
            value: governed,
            next_link: None,
        },
        skipped.len(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StreamingConfigAssessment {
    pub(crate) deployment_count: usize,
    pub(crate) checked_policy_count: usize,
    pub(crate) violations: Vec<StreamingConfigViolation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StreamingConfigViolation {
    MissingRaiPolicy {
        deployment: String,
    },
    NonCanonicalRaiPolicyReference {
        policy: String,
        deployments: Vec<String>,
    },
    MissingRaiPolicyLookup {
        policy: String,
        deployments: Vec<String>,
    },
    RaiPolicyNameMismatch {
        reference: String,
        fetched: Option<String>,
        deployments: Vec<String>,
    },
    SynchronousMode {
        policy: String,
        mode: Option<String>,
        deployments: Vec<String>,
    },
    UnsupportedPolicyShape {
        policy: String,
        issue: String,
        deployments: Vec<String>,
    },
}

pub(crate) fn assess_streaming_configuration(
    deployments: &ArmDeploymentList,
    policies: &BTreeMap<String, Value>,
) -> StreamingConfigAssessment {
    let mut deployments_by_policy = BTreeMap::<String, Vec<String>>::new();
    let mut violations = Vec::new();

    for deployment in &deployments.value {
        let deployment_name = if deployment.name.trim().is_empty() {
            "<unnamed>".to_owned()
        } else {
            deployment.name.clone()
        };
        match deployment.properties.rai_policy_name.as_deref() {
            Some(policy_name) if is_canonical_rai_policy_name(policy_name) => {
                deployments_by_policy
                    .entry(policy_name.to_owned())
                    .or_default()
                    .push(deployment_name);
            }
            Some(policy_name) => {
                violations.push(StreamingConfigViolation::NonCanonicalRaiPolicyReference {
                    policy: policy_name.to_owned(),
                    deployments: vec![deployment_name],
                });
            }
            None => {
                violations.push(StreamingConfigViolation::MissingRaiPolicy {
                    deployment: deployment_name,
                });
            }
        }
    }

    for (policy, deployments) in deployments_by_policy {
        let Some(policy_value) = policies.get(&policy) else {
            violations.push(StreamingConfigViolation::MissingRaiPolicyLookup {
                policy,
                deployments,
            });
            continue;
        };
        let fetched_name = policy_value.get("name").and_then(Value::as_str);
        if fetched_name != Some(policy.as_str()) {
            violations.push(StreamingConfigViolation::RaiPolicyNameMismatch {
                reference: policy,
                fetched: fetched_name.map(str::to_owned),
                deployments,
            });
            continue;
        }
        let mode = policy_mode(policy_value).map(str::to_owned);
        if !rai_policy_mode_allows_streaming(mode.as_deref()) {
            violations.push(StreamingConfigViolation::SynchronousMode {
                policy: policy.clone(),
                mode,
                deployments: deployments.clone(),
            });
        }
        for issue in validate_rai_policy(policy_value) {
            violations.push(StreamingConfigViolation::UnsupportedPolicyShape {
                policy: policy.clone(),
                issue,
                deployments: deployments.clone(),
            });
        }
    }

    StreamingConfigAssessment {
        deployment_count: deployments.value.len(),
        checked_policy_count: policies.len(),
        violations,
    }
}

pub(crate) fn rai_policy_mode_allows_streaming(mode: Option<&str>) -> bool {
    matches!(mode, Some("Asynchronous_filter" | "Deferred"))
}

fn policy_mode(policy: &Value) -> Option<&str> {
    policy.get("properties")?.get("mode")?.as_str()
}

fn validate_rai_policy(policy: &Value) -> Vec<String> {
    let mut issues = Vec::new();
    let Some(root) = policy.as_object() else {
        return vec!["the ARM response must be a policy object".to_owned()];
    };
    validate_policy_resource(root, &mut issues);
    let Some(properties) = root.get("properties") else {
        issues.push("ARM field `properties` is required on a RAI policy".to_owned());
        return issues;
    };
    let Some(properties) = properties.as_object() else {
        issues.push("ARM field `properties` must be an object".to_owned());
        return issues;
    };
    validate_policy_properties(properties, &mut issues);
    issues
}

fn validate_policy_resource(root: &Map<String, Value>, issues: &mut Vec<String>) {
    validate_object_fields(
        root,
        &[
            "etag",
            "id",
            "name",
            "properties",
            "systemData",
            "tags",
            "type",
        ],
        "",
        issues,
    );
    for field in ["etag", "id", "name", "type"] {
        if root.get(field).is_some_and(|value| !value.is_string()) {
            issues.push(format!("ARM field `{field}` must be a string"));
        }
    }
    if root.get("tags").is_some_and(|tags| {
        !tags
            .as_object()
            .is_some_and(|tags| tags.values().all(Value::is_string))
    }) {
        issues.push("ARM field `tags` must be a string-to-string object".to_owned());
    }
    if let Some(system_data) = root.get("systemData") {
        validate_system_data(system_data, issues);
    }
}

fn validate_system_data(system_data: &Value, issues: &mut Vec<String>) {
    let Some(system_data) = system_data.as_object() else {
        issues.push("ARM field `systemData` must be an object".to_owned());
        return;
    };
    validate_object_fields(
        system_data,
        &[
            "createdAt",
            "createdBy",
            "createdByType",
            "lastModifiedAt",
            "lastModifiedBy",
            "lastModifiedByType",
        ],
        "systemData",
        issues,
    );
    for (field, value) in system_data {
        if !value.is_string() {
            issues.push(format!("ARM field `systemData.{field}` must be a string"));
        }
    }
}

fn validate_policy_properties(properties: &Map<String, Value>, issues: &mut Vec<String>) {
    validate_object_fields(
        properties,
        &[
            "basePolicyName",
            "contentFilters",
            "customBlocklists",
            "customTopics",
            "format",
            "mode",
            "safetyProviders",
            "type",
        ],
        "properties",
        issues,
    );
    if properties
        .get("format")
        .is_some_and(|value| value.as_str() != Some("ContentFilters"))
    {
        issues.push(
            "ARM field `properties.format` must be `ContentFilters` for Azure OpenAI content filters"
                .to_owned(),
        );
    }
    for field in ["basePolicyName", "mode"] {
        if properties
            .get(field)
            .is_some_and(|value| !value.is_string())
        {
            issues.push(format!("ARM field `properties.{field}` must be a string"));
        }
    }
    if properties.get("type").is_some_and(|policy_type| {
        !matches!(policy_type.as_str(), Some("UserManaged" | "SystemManaged"))
    }) {
        issues.push(
            "ARM field `properties.type` must be `UserManaged` or `SystemManaged`".to_owned(),
        );
    }
    validate_empty_feature_list(properties, "customBlocklists", "custom blocklists", issues);
    validate_empty_feature_list(properties, "customTopics", "custom topics", issues);
    validate_empty_feature_list(
        properties,
        "safetyProviders",
        "additional safety providers",
        issues,
    );
    validate_content_filters(properties.get("contentFilters"), issues);
}

fn validate_empty_feature_list(
    properties: &Map<String, Value>,
    field: &str,
    label: &str,
    issues: &mut Vec<String>,
) {
    let Some(value) = properties.get(field) else {
        return;
    };
    match value.as_array() {
        Some(entries) if entries.is_empty() => {}
        Some(_) => issues.push(format!(
            "{label} are not allowed; remove them in the Azure AI Foundry portal under Content filters or clear ARM `properties.{field}`"
        )),
        None => issues.push(format!(
            "ARM field `properties.{field}` must be an empty array; remove this feature in the Azure AI Foundry portal or ARM"
        )),
    }
}

const CONTENT_FILTER_ALLOWLIST_GUIDANCE: &str = concat!(
    "use only the four standard harm categories (`Hate`, `Sexual`, `Violence`, `Selfharm`) with `Prompt` or `Completion` source, `Low`, `Medium`, or `High` `severityThreshold`, and boolean `enabled` and `blocking` fields; ",
    "`Jailbreak` is supported only when enabled on `Prompt`, with either blocking value and no `severityThreshold`; ",
    "`Protected Material Text` is supported only when enabled on `Completion` with `blocking: true` and no `severityThreshold`; ",
    "and `Protected Material Code` is supported only when enabled on `Completion` in annotate-only mode (`blocking: false`) with no `severityThreshold`. ",
    "If `action` is `BLOCKING` or `ANNOTATING`, it must agree with `blocking`; `NONE` is interpreted using `blocking`. ",
    "Edit the policy in Azure AI Foundry > Content filters or through ARM.",
);

fn validate_content_filters(filters: Option<&Value>, issues: &mut Vec<String>) {
    match filters {
        Some(Value::Array(filters)) => {
            let mut seen = std::collections::BTreeSet::new();
            for (index, filter) in filters.iter().enumerate() {
                validate_content_filter(filter, index, &mut seen, issues);
            }
        }
        Some(_) => issues.push(
            format!(
                "ARM field `properties.contentFilters` must be an array; {CONTENT_FILTER_ALLOWLIST_GUIDANCE}"
            ),
        ),
        None => issues.push(
            format!(
                "ARM field `properties.contentFilters` is required; {CONTENT_FILTER_ALLOWLIST_GUIDANCE}"
            ),
        ),
    }
}

fn validate_object_fields(
    object: &Map<String, Value>,
    allowed: &[&str],
    prefix: &str,
    issues: &mut Vec<String>,
) {
    for field in object
        .keys()
        .filter(|field| !allowed.contains(&field.as_str()))
    {
        let path = if prefix.is_empty() {
            field.clone()
        } else {
            format!("{prefix}.{field}")
        };
        issues.push(format!(
            "unsupported ARM field `{path}`; remove it in the Azure AI Foundry policy or update the policy through ARM to use the supported fields"
        ));
    }
}

#[derive(Clone, Copy)]
enum AllowedContentFilter {
    HarmCategory,
    Jailbreak,
    ProtectedMaterialText,
    ProtectedMaterialCode,
}

fn validate_content_filter(
    filter: &Value,
    index: usize,
    seen: &mut std::collections::BTreeSet<(String, String)>,
    issues: &mut Vec<String>,
) {
    let prefix = format!("properties.contentFilters[{index}]");
    let Some(filter) = filter.as_object() else {
        issues.push(format!(
            "ARM field `{prefix}` must be an object; remove it or replace it with an allowed filter in the Azure AI Foundry portal"
        ));
        return;
    };
    validate_object_fields(
        filter,
        &[
            "action",
            "blocking",
            "enabled",
            "name",
            "severityThreshold",
            "source",
        ],
        &prefix,
        issues,
    );
    let Some(name) = filter.get("name").and_then(Value::as_str) else {
        issues.push(format!(
            "ARM field `{prefix}.name` must name an allowed filter; edit the filter in Azure AI Foundry > Content filters"
        ));
        return;
    };
    let normalized = name.to_ascii_lowercase();
    let Some(filter_kind) = allowed_content_filter(&normalized) else {
        let feature = rejected_content_filter_feature(&normalized);
        issues.push(format!(
            "{feature} (`{name}`) is not allowed; remove this row from Azure AI Foundry > Content filters or from ARM `properties.contentFilters`"
        ));
        return;
    };
    let enabled = filter.get("enabled").and_then(Value::as_bool);
    let blocking = filter.get("blocking").and_then(Value::as_bool);
    let source = filter.get("source").and_then(Value::as_str);
    validate_filter_basics(&prefix, enabled, blocking, source, issues);
    match filter_kind {
        AllowedContentFilter::HarmCategory => {
            validate_harm_category_filter(filter, &prefix, issues);
        }
        AllowedContentFilter::Jailbreak => {
            validate_jailbreak_filter(&prefix, filter, enabled, source, issues);
        }
        AllowedContentFilter::ProtectedMaterialText => {
            validate_protected_material_filter(
                &prefix,
                "Protected Material Text",
                true,
                filter,
                issues,
            );
        }
        AllowedContentFilter::ProtectedMaterialCode => {
            validate_protected_material_filter(
                &prefix,
                "Protected Material Code",
                false,
                filter,
                issues,
            );
        }
    }
    validate_filter_action(&prefix, filter, blocking, issues);
    if let Some(source) = source {
        if !seen.insert((normalized, source.to_owned())) {
            issues.push(format!(
                "duplicate `{name}` filter for `{source}` in ARM `properties.contentFilters`; keep one row in Azure AI Foundry > Content filters"
            ));
        }
    }
}

fn allowed_content_filter(name: &str) -> Option<AllowedContentFilter> {
    if matches!(name, "hate" | "sexual" | "violence" | "selfharm") {
        Some(AllowedContentFilter::HarmCategory)
    } else if name == "jailbreak" {
        Some(AllowedContentFilter::Jailbreak)
    } else if name == "protected material text" {
        Some(AllowedContentFilter::ProtectedMaterialText)
    } else if name == "protected material code" {
        Some(AllowedContentFilter::ProtectedMaterialCode)
    } else {
        None
    }
}

fn rejected_content_filter_feature(name: &str) -> &'static str {
    match name {
        "pii" | "personally identifiable information" => "PII filtering",
        "spotlighting" => "Spotlighting",
        "indirectattack" | "indirect attack" => "indirect-attack prompt filtering",
        "profanity" => "profanity filtering",
        "groundedness" => "groundedness filtering",
        _ => "unsupported content filtering",
    }
}

fn validate_filter_basics(
    prefix: &str,
    enabled: Option<bool>,
    blocking: Option<bool>,
    source: Option<&str>,
    issues: &mut Vec<String>,
) {
    if enabled.is_none() {
        issues.push(format!(
            "ARM field `{prefix}.enabled` must be a boolean; edit the filter in Azure AI Foundry > Content filters"
        ));
    }
    if blocking.is_none() {
        issues.push(format!(
            "ARM field `{prefix}.blocking` must be a boolean; edit the filter in Azure AI Foundry > Content filters"
        ));
    }
    if !matches!(source, Some("Prompt" | "Completion")) {
        issues.push(format!(
            "ARM field `{prefix}.source` must be `Prompt` or `Completion`; edit the filter in Azure AI Foundry > Content filters"
        ));
    }
}

fn validate_harm_category_filter(
    filter: &Map<String, Value>,
    prefix: &str,
    issues: &mut Vec<String>,
) {
    if !matches!(
        filter.get("severityThreshold").and_then(Value::as_str),
        Some("Low" | "Medium" | "High")
    ) {
        issues.push(format!(
            "ARM field `{prefix}.severityThreshold` must be `Low`, `Medium`, or `High`; edit the filter in Azure AI Foundry > Content filters"
        ));
    }
}

fn validate_jailbreak_filter(
    prefix: &str,
    filter: &Map<String, Value>,
    enabled: Option<bool>,
    source: Option<&str>,
    issues: &mut Vec<String>,
) {
    if source != Some("Prompt") {
        issues.push(format!(
            "Jailbreak detection must use `Prompt`; edit ARM `{prefix}.source` or Azure AI Foundry > Content filters"
        ));
    }
    if enabled != Some(true) {
        issues.push(format!(
            "Jailbreak detection is allowed only when enabled; set enabled=true in Azure AI Foundry > Content filters or ARM `{prefix}`"
        ));
    }
    if filter.contains_key("severityThreshold") {
        issues.push(format!(
            "ARM field `{prefix}.severityThreshold` is not supported for Jailbreak; remove it in Azure AI Foundry > Content filters or ARM"
        ));
    }
}

fn validate_protected_material_filter(
    prefix: &str,
    name: &str,
    expected_blocking: bool,
    filter: &Map<String, Value>,
    issues: &mut Vec<String>,
) {
    let enabled = filter.get("enabled").and_then(Value::as_bool);
    let blocking = filter.get("blocking").and_then(Value::as_bool);
    let source = filter.get("source").and_then(Value::as_str);
    if enabled != Some(true) {
        issues.push(format!(
            "{name} detection is allowed only when enabled; set enabled=true in Azure AI Foundry > Content filters or ARM `{prefix}`"
        ));
    }
    if blocking != Some(expected_blocking) {
        let mode = if expected_blocking {
            "blocking"
        } else {
            "annotate-only"
        };
        issues.push(format!(
            "{name} detection is allowed only in its Microsoft documented {mode} mode; set blocking={expected_blocking} in Azure AI Foundry > Content filters or ARM `{prefix}`"
        ));
    }
    if source != Some("Completion") {
        issues.push(format!(
            "{name} detection must use `Completion`; edit ARM `{prefix}.source` or Azure AI Foundry > Content filters"
        ));
    }
    if filter.contains_key("severityThreshold") {
        issues.push(format!(
            "ARM field `{prefix}.severityThreshold` is not supported for {name}; remove it in Azure AI Foundry > Content filters or ARM"
        ));
    }
}

fn validate_filter_action(
    prefix: &str,
    filter: &Map<String, Value>,
    blocking: Option<bool>,
    issues: &mut Vec<String>,
) {
    let Some(action) = filter.get("action") else {
        return;
    };
    let allowed_action = match action.as_str() {
        Some("NONE" | "None") => true,
        Some("BLOCKING") => blocking == Some(true),
        Some("ANNOTATING") => blocking == Some(false),
        _ => false,
    };
    if !allowed_action {
        issues.push(format!(
            "ARM field `{prefix}.action` must be `NONE` or `None`, `BLOCKING` with blocking=true, or `ANNOTATING` with blocking=false; edit the action in Azure AI Foundry > Content filters or remove ARM `{prefix}.action`"
        ));
    }
}

pub(crate) fn log_streaming_assessment(assessment: &StreamingConfigAssessment) -> Result<()> {
    if assessment.deployment_count == 0 {
        tracing::info!("no Azure OpenAI deployments to check for streaming configuration");
        return Ok(());
    }

    if assessment.violations.is_empty() {
        tracing::info!(
            deployment_count = assessment.deployment_count,
            rai_policy_count = assessment.checked_policy_count,
            "streaming configuration verified: all referenced Azure OpenAI RAI policies use Asynchronous_filter or Deferred",
        );
        return Ok(());
    }

    let violation_messages = assessment
        .violations
        .iter()
        .map(StreamingConfigViolation::message)
        .collect::<Vec<_>>()
        .join("; ");
    tracing::error!(
        violations = %violation_messages,
        "Azure OpenAI streaming configuration failed",
    );
    bail!("Azure OpenAI streaming configuration failed: {violation_messages}");
}

impl StreamingConfigViolation {
    fn message(&self) -> String {
        match self {
            Self::MissingRaiPolicy { deployment } => {
                format!(
                    "deployment '{deployment}' has no properties.raiPolicyName; assign a policy with `mode` Asynchronous_filter in Azure AI Foundry or ARM `properties.raiPolicyName`; policy references must be canonical"
                )
            }
            Self::NonCanonicalRaiPolicyReference {
                policy,
                deployments,
            } => format!(
                "deployment(s) '{}' reference noncanonical RAI policy '{policy}'; policy references must be canonical",
                deployments.join(", ")
            ),
            Self::MissingRaiPolicyLookup {
                policy,
                deployments,
            } => format!(
                "no RAI policy lookup was found for reference '{policy}' used by deployment(s) '{}'; policy references must be canonical",
                deployments.join(", ")
            ),
            Self::RaiPolicyNameMismatch {
                reference,
                fetched,
                deployments,
            } => format!(
                "deployment(s) '{}' reference RAI policy '{reference}' but ARM returned policy '{}'; policy references must be canonical",
                deployments.join(", "),
                fetched.as_deref().unwrap_or("<missing name>")
            ),
            Self::SynchronousMode {
                policy,
                mode,
                deployments,
            } => {
                let mode = mode.as_deref().unwrap_or("<missing>");
                format!(
                    "deployment(s) '{}' reference RAI policy '{policy}' with synchronous mode '{mode}'; set Azure AI Foundry Content filter mode to Asynchronous_filter or set ARM `properties.mode` to `Asynchronous_filter`",
                    deployments.join(", ")
                )
            }
            Self::UnsupportedPolicyShape {
                policy,
                issue,
                deployments,
            } => format!(
                "deployment(s) '{}' reference RAI policy '{policy}' from its ARM GET at api-version `{RAI_POLICY_API_VERSION}` with an unsupported policy shape: {issue}",
                deployments.join(", ")
            ),
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests intentionally fail hard on malformed fixtures"
)]
mod tests {
    use super::*;
    use crate::arm::ArmDeploymentList;

    fn deployments_from_json(json: &str) -> ArmDeploymentList {
        serde_json::from_str(json).expect("deployment fixture must parse")
    }

    fn rai_policy_from_json(json: &str) -> Value {
        serde_json::from_str(json).expect("RAI policy fixture must parse")
    }

    fn policy_map(name: &str, mut policy: Value) -> BTreeMap<String, Value> {
        if let Some(object) = policy.as_object_mut() {
            object.insert("name".to_owned(), Value::String(name.to_owned()));
        }
        BTreeMap::from([(name.to_owned(), policy)])
    }

    #[test]
    fn streaming_configuration_accepts_asynchronous_filter_mode() {
        let deployments = deployments_from_json(
            r#"{
                "value": [{
                    "name": "gpt-5",
                    "properties": {"raiPolicyName": "async-policy"}
                }]
            }"#,
        );
        let policy = rai_policy_from_json(
            r#"{
                "properties": {"mode": "Asynchronous_filter", "contentFilters": []}
            }"#,
        );
        let policies = policy_map("async-policy", policy);

        let assessment = assess_streaming_configuration(&deployments, &policies);
        assert!(assessment.violations.is_empty(), "{assessment:?}");
    }

    #[test]
    fn streaming_configuration_accepts_legacy_deferred_mode() {
        let deployments = deployments_from_json(
            r#"{
                "value": [{
                    "name": "gpt-5",
                    "properties": {"raiPolicyName": "deferred-policy"}
                }]
            }"#,
        );
        let policy = rai_policy_from_json(
            r#"{
                "properties": {"mode": "Deferred", "contentFilters": []}
            }"#,
        );
        let policies = policy_map("deferred-policy", policy);

        let assessment = assess_streaming_configuration(&deployments, &policies);
        assert!(assessment.violations.is_empty(), "{assessment:?}");
    }

    #[test]
    fn streaming_configuration_rejects_blocking_mode() {
        let deployments = deployments_from_json(
            r#"{
                "value": [{
                    "name": "gpt-5",
                    "properties": {"raiPolicyName": "blocking-policy"}
                }]
            }"#,
        );
        let policy = rai_policy_from_json(
            r#"{
                "properties": {"mode": "Blocking", "contentFilters": []}
            }"#,
        );
        let policies = policy_map("blocking-policy", policy);

        let assessment = assess_streaming_configuration(&deployments, &policies);
        assert_eq!(
            assessment.violations,
            vec![StreamingConfigViolation::SynchronousMode {
                policy: "blocking-policy".to_owned(),
                mode: Some("Blocking".to_owned()),
                deployments: vec!["gpt-5".to_owned()],
            }]
        );
    }

    #[test]
    fn streaming_configuration_rejects_default_mode() {
        let deployments = deployments_from_json(
            r#"{
                "value": [{
                    "name": "gpt-5",
                    "properties": {"raiPolicyName": "default-policy"}
                }]
            }"#,
        );
        let policy = rai_policy_from_json(
            r#"{
                "properties": {"mode": "Default", "contentFilters": []}
            }"#,
        );
        let policies = policy_map("default-policy", policy);

        let assessment = assess_streaming_configuration(&deployments, &policies);
        assert_eq!(
            assessment.violations,
            vec![StreamingConfigViolation::SynchronousMode {
                policy: "default-policy".to_owned(),
                mode: Some("Default".to_owned()),
                deployments: vec!["gpt-5".to_owned()],
            }]
        );
    }

    #[test]
    fn streaming_configuration_rejects_missing_mode() {
        let deployments = deployments_from_json(
            r#"{
                "value": [{
                    "name": "gpt-5",
                    "properties": {"raiPolicyName": "missing-mode-policy"}
                }]
            }"#,
        );
        let policy = rai_policy_from_json(
            r#"{
                "properties": {"contentFilters": []}
            }"#,
        );
        let policies = policy_map("missing-mode-policy", policy);

        let assessment = assess_streaming_configuration(&deployments, &policies);
        assert_eq!(
            assessment.violations,
            vec![StreamingConfigViolation::SynchronousMode {
                policy: "missing-mode-policy".to_owned(),
                mode: None,
                deployments: vec!["gpt-5".to_owned()],
            }]
        );
    }

    #[test]
    fn policy_references_must_be_canonical_and_resolve_to_the_fetched_name() {
        let deployments = deployments_from_json(
            r#"{
                "value": [
                    {"name": "leading", "properties": {"raiPolicyName": " policy"}},
                    {"name": "trailing", "properties": {"raiPolicyName": "policy "}},
                    {"name": "empty", "properties": {"raiPolicyName": ""}},
                    {"name": "unresolved", "properties": {"raiPolicyName": "missing"}},
                    {"name": "mismatch", "properties": {"raiPolicyName": "expected"}}
                ]
            }"#,
        );
        let mismatched_policy = rai_policy_from_json(
            r#"{
                "name": "different",
                "properties": {"mode": "Asynchronous_filter", "contentFilters": []}
            }"#,
        );
        let policies = BTreeMap::from([("expected".to_owned(), mismatched_policy)]);

        let assessment = assess_streaming_configuration(&deployments, &policies);
        let messages = assessment
            .violations
            .iter()
            .map(StreamingConfigViolation::message)
            .collect::<Vec<_>>();

        assert_eq!(assessment.violations.len(), 5);
        assert!(messages
            .iter()
            .all(|message| message.contains("policy references must be canonical")));
        assert!(messages.iter().any(|message| message.contains("leading")));
        assert!(messages.iter().any(|message| message.contains("trailing")));
        assert!(messages.iter().any(|message| message.contains("empty")));
        assert!(messages.iter().any(|message| message.contains("missing")));
        assert!(messages
            .iter()
            .any(|message| message.contains("expected") && message.contains("different")));
    }

    /// One `AIServices` account can serve BOTH upstreams: GPT deployments for
    /// `OPENAI_UPSTREAM=azure` and Claude deployments for
    /// `ANTHROPIC_UPSTREAM=foundry`. Microsoft's own Claude templates set
    /// `raiPolicyName: Microsoft.DefaultV2` — a synchronous mode — so judging a
    /// Claude deployment by Azure's RAI filter would fail the boot gate on an
    /// account that is perfectly fine. Azure's filter is not in Claude's path.
    #[test]
    fn a_mixed_account_does_not_fail_on_its_claude_deployments() {
        let all = deployments_from_json(
            r#"{"value": [
                {"name": "gpt-5", "properties": {
                    "model": {"format": "OpenAI", "name": "gpt-5"},
                    "raiPolicyName": "async-policy"
                }},
                {"name": "claude-opus-4-8", "properties": {
                    "model": {"format": "Anthropic", "name": "claude-opus-4-8"},
                    "raiPolicyName": "Microsoft.DefaultV2"
                }}
            ]}"#,
        );
        let (governed, skipped) = split_azure_governed_deployments(all);
        assert_eq!(skipped, 1, "the Claude deployment must be skipped");
        assert_eq!(governed.value.len(), 1);
        assert_eq!(governed.value[0].name, "gpt-5");

        // The Claude deployment's synchronous RAI policy is never consulted, so
        // the account passes on the strength of its GPT deployment alone.
        let policies = policy_map(
            "async-policy",
            rai_policy_from_json(
                r#"{"properties":{"mode":"Asynchronous_filter","contentFilters":[]}}"#,
            ),
        );
        let assessment = assess_streaming_configuration(&governed, &policies);
        assert!(assessment.violations.is_empty(), "{assessment:?}");
        assert!(log_streaming_assessment(&assessment).is_ok());
    }

    /// A model format we do not recognise might be governed by Azure's filter,
    /// so it must still be checked — only the exactly-known Anthropic value is
    /// skipped.
    #[test]
    fn an_unknown_model_format_is_still_checked() {
        let all = deployments_from_json(
            r#"{"value": [
                {"name": "mystery", "properties": {"model": {"format": "FutureVendor2027"}}},
                {"name": "no-format", "properties": {}}
            ]}"#,
        );
        let (governed, skipped) = split_azure_governed_deployments(all);
        assert_eq!(skipped, 0);
        assert_eq!(governed.value.len(), 2);

        // Neither declares an RAI policy, so both are treated as buffering.
        let assessment = assess_streaming_configuration(&governed, &BTreeMap::new());
        assert_eq!(assessment.violations.len(), 2, "{assessment:?}");
    }

    #[test]
    fn streaming_configuration_accepts_empty_deployments_list() {
        let deployments = deployments_from_json(r#"{"value": []}"#);
        let policies = BTreeMap::new();

        let assessment = assess_streaming_configuration(&deployments, &policies);
        assert_eq!(assessment.deployment_count, 0);
        assert!(assessment.violations.is_empty(), "{assessment:?}");
    }

    #[test]
    fn log_streaming_assessment_always_fails_on_synchronous_deployment() {
        // Async-filter enforcement is gm policy; there is no flag to disable it.
        let deployments = deployments_from_json(
            r#"{
                "value": [{
                    "name": "gpt-5",
                    "properties": {"raiPolicyName": "blocking-policy"}
                }]
            }"#,
        );
        let policy =
            rai_policy_from_json(r#"{"properties":{"mode":"Blocking","contentFilters":[]}}"#);
        let policies = policy_map("blocking-policy", policy);
        let assessment = assess_streaming_configuration(&deployments, &policies);

        let err = log_streaming_assessment(&assessment)
            .expect_err("synchronous deployment must always fail verification");
        assert!(
            err.to_string().contains("streaming configuration failed"),
            "{err}"
        );
    }

    #[test]
    fn log_streaming_assessment_passes_on_async_deployment() {
        let deployments = deployments_from_json(
            r#"{
                "value": [{
                    "name": "gpt-5",
                    "properties": {"raiPolicyName": "async-policy"}
                }]
            }"#,
        );
        let policy = rai_policy_from_json(
            r#"{"properties":{"mode":"Asynchronous_filter","contentFilters":[]}}"#,
        );
        let policies = policy_map("async-policy", policy);
        let assessment = assess_streaming_configuration(&deployments, &policies);

        assert!(
            log_streaming_assessment(&assessment).is_ok(),
            "Asynchronous_filter deployment must pass"
        );
    }

    #[test]
    fn log_streaming_assessment_passes_on_empty_deployments() {
        let deployments = deployments_from_json(r#"{"value": []}"#);
        let assessment = assess_streaming_configuration(&deployments, &BTreeMap::new());

        assert!(
            log_streaming_assessment(&assessment).is_ok(),
            "zero deployments must pass"
        );
    }

    fn one_openai_deployment() -> ArmDeploymentList {
        deployments_from_json(
            r#"{"value":[{"name":"gpt-5","properties":{"raiPolicyName":"policy"}}]}"#,
        )
    }

    fn policy_assessment(policy: Value) -> StreamingConfigAssessment {
        assess_streaming_configuration(&one_openai_deployment(), &policy_map("policy", policy))
    }

    fn policy_json(properties: &Value) -> Value {
        serde_json::json!({"properties": properties})
    }

    #[test]
    fn allowlisted_harm_filters_and_annotate_only_jailbreak_pass() {
        let policy = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "basePolicyName": "Microsoft.DefaultV2",
            "contentFilters": [
                {"name":"Hate","enabled":true,"blocking":true,"severityThreshold":"Medium","source":"Prompt"},
                {"name":"Violence","enabled":true,"blocking":true,"severityThreshold":"High","source":"Completion"},
                {"name":"Jailbreak","enabled":true,"blocking":false,"source":"Prompt"}
            ]
        }));

        let assessment = policy_assessment(policy);
        assert!(assessment.violations.is_empty(), "{assessment:?}");
    }

    #[test]
    fn live_async_policy_capture_passes_streaming_assessment() {
        let policy =
            rai_policy_from_json(include_str!("../../fixtures/rai-live-async-policy.json"));
        let assessment = policy_assessment(policy);

        assert!(assessment.violations.is_empty(), "{assessment:?}");
    }

    #[test]
    fn none_action_uses_the_blocking_field() {
        let policy = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "contentFilters": [
                {"name":"Hate","enabled":true,"blocking":true,"severityThreshold":"Medium","source":"Prompt","action":"NONE"},
                {"name":"Sexual","enabled":true,"blocking":false,"severityThreshold":"Medium","source":"Completion","action":"NONE"}
            ]
        }));

        let assessment = policy_assessment(policy);
        assert!(assessment.violations.is_empty(), "{assessment:?}");
    }

    #[test]
    fn actions_that_contradict_blocking_are_rejected() {
        for (action, blocking) in [("BLOCKING", false), ("ANNOTATING", true)] {
            let policy = policy_json(&serde_json::json!({
                "mode": "Asynchronous_filter",
                "contentFilters": [{
                    "name":"Hate",
                    "enabled":true,
                    "blocking":blocking,
                    "severityThreshold":"Medium",
                    "source":"Prompt",
                    "action":action
                }]
            }));

            let assessment = policy_assessment(policy);
            assert!(
                assessment.violations.iter().any(|violation| {
                    violation
                        .message()
                        .contains("properties.contentFilters[0].action")
                }),
                "{action} with blocking={blocking} must fail: {assessment:?}"
            );
        }
    }

    #[test]
    fn content_filters_policy_format_is_accepted() {
        let policy = policy_json(&serde_json::json!({
            "format": "ContentFilters",
            "mode": "Asynchronous_filter",
            "contentFilters": []
        }));

        let assessment = policy_assessment(policy);
        assert!(assessment.violations.is_empty(), "{assessment:?}");
    }

    #[test]
    fn unsupported_policy_format_is_rejected() {
        for format in ["ACS", "FuturePolicy"] {
            let policy = policy_json(&serde_json::json!({
                "format": format,
                "mode": "Asynchronous_filter",
                "contentFilters": []
            }));

            let assessment = policy_assessment(policy);
            let messages = assessment
                .violations
                .iter()
                .map(StreamingConfigViolation::message)
                .collect::<Vec<_>>();
            assert!(
                messages.iter().any(|message| {
                    message.contains("policy 'policy'")
                        && message.contains("api-version `2026-11-01`")
                        && message.contains("properties.format")
                }),
                "{format} policy format must be reported for the referenced ARM response: {messages:?}"
            );
        }
    }

    #[test]
    fn constructed_default_v2_variant_is_rejected_for_its_synchronous_mode() {
        let policy = rai_policy_from_json(include_str!(
            "../../fixtures/rai-default-v2-constructed-variant.json"
        ));
        let assessment = policy_assessment(policy);

        assert_eq!(assessment.violations.len(), 1, "{assessment:?}");
        assert!(matches!(
            &assessment.violations[0],
            StreamingConfigViolation::SynchronousMode {
                mode: Some(mode),
                ..
            } if mode == "Default"
        ));
    }

    #[test]
    fn documented_async_custom_policy_derived_from_default_v2_passes() {
        let policy = rai_policy_from_json(include_str!(
            "../../fixtures/rai-default-v2-async-custom.json"
        ));
        let assessment = policy_assessment(policy);

        assert!(assessment.violations.is_empty(), "{assessment:?}");
    }

    #[test]
    fn protected_material_filters_reject_modes_outside_the_default_configuration() {
        for (name, blocking) in [
            ("Protected Material Text", false),
            ("Protected Material Code", true),
        ] {
            let mut policy = rai_policy_from_json(include_str!(
                "../../fixtures/rai-default-v2-async-custom.json"
            ));
            let filters = policy["properties"]["contentFilters"]
                .as_array_mut()
                .expect("content-filter fixture array");
            let filter = filters
                .iter_mut()
                .find(|filter| filter["name"] == name)
                .expect("protected-material row");
            filter["blocking"] = Value::Bool(blocking);

            let assessment = policy_assessment(policy);
            let messages = assessment
                .violations
                .iter()
                .map(StreamingConfigViolation::message)
                .collect::<Vec<_>>();
            assert!(
                messages
                    .iter()
                    .any(|message| message.contains("Microsoft documented")),
                "{name} with blocking={blocking} should fail: {messages:?}"
            );
        }
    }

    #[test]
    fn documented_policy_fixtures_reject_each_disallowed_feature() {
        let fixtures = [
            (
                include_str!("../../fixtures/rai-reject-custom-blocklists.json"),
                "custom blocklists",
            ),
            (
                include_str!("../../fixtures/rai-reject-safety-providers.json"),
                "additional safety providers",
            ),
            (
                include_str!("../../fixtures/rai-reject-pii.json"),
                "PII filtering",
            ),
            (
                include_str!("../../fixtures/rai-reject-spotlighting.json"),
                "Spotlighting",
            ),
            (
                include_str!("../../fixtures/rai-reject-indirect-attack-document.json"),
                "indirect-attack prompt filtering",
            ),
            (
                include_str!("../../fixtures/rai-reject-egress-policy.json"),
                "properties.egressPolicy",
            ),
        ];

        for (fixture, expected_finding) in fixtures {
            let policy = rai_policy_from_json(fixture);
            let assessment = policy_assessment(policy);
            let messages = assessment
                .violations
                .iter()
                .map(StreamingConfigViolation::message)
                .collect::<Vec<_>>();
            assert!(
                messages
                    .iter()
                    .any(|message| message.contains(expected_finding)),
                "expected {expected_finding:?} in {messages:?}"
            );
        }
    }

    #[test]
    fn egress_policy_get_fixture_contains_effective_defaults() {
        let policy =
            rai_policy_from_json(include_str!("../../fixtures/rai-reject-egress-policy.json"));
        assert_eq!(policy["properties"]["egressPolicy"]["mode"], "Enforced");
        assert_eq!(
            policy["properties"]["egressPolicy"]["defaultAction"],
            "Deny"
        );
    }

    #[test]
    fn documented_unknown_fields_are_rejected_at_each_resource_level() {
        let policy = rai_policy_from_json(include_str!(
            "../../fixtures/rai-reject-unknown-fields.json"
        ));
        let assessment = policy_assessment(policy);
        let messages = assessment
            .violations
            .iter()
            .map(StreamingConfigViolation::message)
            .collect::<Vec<_>>();

        for expected_field in [
            "futureResourceField",
            "properties.futureFeature",
            "properties.contentFilters[0].futureFilterField",
        ] {
            assert!(
                messages
                    .iter()
                    .any(|message| message.contains(expected_field)),
                "expected {expected_field:?} in {messages:?}"
            );
        }
    }

    #[test]
    fn custom_blocklists_produce_a_finding() {
        let policy = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "contentFilters": [],
            "customBlocklists": [{"blocklistName":"restricted","blocking":true,"source":"Prompt"}]
        }));

        let assessment = policy_assessment(policy);
        assert!(assessment.violations.iter().any(|violation| {
            violation.message().contains("custom blocklists")
                && violation.message().contains("properties.customBlocklists")
        }));
    }

    #[test]
    fn custom_topics_must_be_an_empty_array() {
        let empty_topics = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "contentFilters": [],
            "customTopics": []
        }));
        let empty_assessment = policy_assessment(empty_topics);
        assert!(
            empty_assessment.violations.is_empty(),
            "an empty customTopics list adds no feature: {empty_assessment:?}"
        );

        let configured_topics = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "contentFilters": [],
            "customTopics": [{"name": "custom-topic"}]
        }));
        let configured_assessment = policy_assessment(configured_topics);
        assert!(configured_assessment.violations.iter().any(|violation| {
            violation.message().contains("custom topics")
                && violation.message().contains("properties.customTopics")
        }));
    }

    #[test]
    fn pii_filters_produce_a_finding() {
        let policy = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "contentFilters": [{"name":"PII","enabled":true,"blocking":true,"source":"Completion"}]
        }));

        let assessment = policy_assessment(policy);
        assert!(assessment
            .violations
            .iter()
            .any(|violation| violation.message().contains("PII filtering")));
    }

    #[test]
    fn spotlighting_filters_produce_a_finding() {
        let policy = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "contentFilters": [{"name":"Spotlighting","enabled":true,"blocking":true,"source":"Prompt"}]
        }));

        let assessment = policy_assessment(policy);
        assert!(assessment
            .violations
            .iter()
            .any(|violation| violation.message().contains("Spotlighting")));
    }

    #[test]
    fn blocking_jailbreak_on_prompt_passes() {
        let policy = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "contentFilters": [{"name":"Jailbreak","enabled":true,"blocking":true,"source":"Prompt"}]
        }));

        let assessment = policy_assessment(policy);
        assert!(assessment.violations.is_empty(), "{assessment:?}");
    }

    #[test]
    fn blocking_jailbreak_fixture_passes() {
        let policy =
            rai_policy_from_json(include_str!("../../fixtures/rai-blocking-jailbreak.json"));
        let assessment = policy_assessment(policy);

        assert!(assessment.violations.is_empty(), "{assessment:?}");
    }

    #[test]
    fn indirect_attack_prompt_shields_produce_a_finding() {
        let policy = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "contentFilters": [{"name":"Indirect Attack","enabled":true,"blocking":false,"source":"Prompt"}]
        }));

        let assessment = policy_assessment(policy);
        assert!(assessment.violations.iter().any(|violation| {
            violation
                .message()
                .contains("indirect-attack prompt filtering")
        }));
    }

    #[test]
    fn retry_filter_actions_produce_a_finding() {
        let policy = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "contentFilters": [{
                "name":"Hate",
                "enabled":true,
                "blocking":true,
                "severityThreshold":"Medium",
                "source":"Completion",
                "action":"RETRY"
            }]
        }));

        let assessment = policy_assessment(policy);
        assert!(assessment.violations.iter().any(|violation| {
            violation
                .message()
                .contains("properties.contentFilters[0].action")
                && violation
                    .message()
                    .contains("Azure AI Foundry > Content filters")
        }));
    }

    #[test]
    fn egress_content_transforms_produce_a_finding() {
        let policy = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "contentFilters": [],
            "egressPolicy": {"mode":"Enforced","rules":[{"name":"rewrite","ruleType":"Fqdn","action":{"actionType":"Transform"}}]}
        }));

        let assessment = policy_assessment(policy);
        assert!(assessment
            .violations
            .iter()
            .any(|violation| { violation.message().contains("properties.egressPolicy") }));
    }

    #[test]
    fn unknown_policy_fields_produce_a_finding() {
        let policy = policy_json(&serde_json::json!({
            "mode": "Asynchronous_filter",
            "contentFilters": [],
            "futureFeature": true
        }));

        let assessment = policy_assessment(policy);
        assert!(assessment
            .violations
            .iter()
            .any(|violation| violation.message().contains("properties.futureFeature")));
    }
}
