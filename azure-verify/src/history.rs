//! Azure Activity Log reads and account change-history assessment.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::StatusCode;
use serde::Deserialize;

use crate::arm::{
    civil_from_days, days_from_civil, days_in_month, encode_path_segment, ArmPage, ArmRequestClass,
    AzureHttpStatusError, PagedRead,
};
use crate::endpoint::AzureEndpoint;
use crate::{AzureProvider, AzureVerifier, AzureVerifyConfig};

const ACTIVITY_LOG_API_VERSION: &str = "2015-04-01";
const ACTIVITY_LOG_SELECT: &str =
    "authorization,correlationId,eventTimestamp,operationId,operationName,resourceId,status";
const DOCTOR_LOOKBACK: Duration = Duration::from_secs(90 * 24 * 60 * 60 - 60 * 60);

#[derive(Debug, Deserialize)]
pub(crate) struct ActivityLogPage {
    pub(crate) value: Vec<ActivityEvent>,
    #[serde(rename = "nextLink")]
    pub(crate) next_link: Option<String>,
}

impl ArmPage for ActivityLogPage {
    type Item = ActivityEvent;

    fn into_parts(self) -> (Vec<Self::Item>, Option<String>) {
        (self.value, self.next_link)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityEvent {
    #[serde(default)]
    pub(crate) authorization: Option<ActivityAuthorization>,
    #[serde(default)]
    pub(crate) operation_name: Option<ActivityOperationName>,
    #[serde(default)]
    pub(crate) operation_id: Option<String>,
    #[serde(default)]
    pub(crate) correlation_id: Option<String>,
    #[serde(default)]
    pub(crate) resource_id: Option<String>,
    #[serde(default)]
    pub(crate) status: Option<ActivityStatus>,
    #[serde(default)]
    pub(crate) event_timestamp: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ActivityAuthorization {
    #[serde(default)]
    pub(crate) action: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ActivityOperationName {
    #[serde(default)]
    pub(crate) value: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ActivityStatus {
    #[serde(default)]
    pub(crate) value: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AzureChangeKind {
    /// A change to a configuration checked by the capture verifier.
    CaptureSetting,
    /// A deployment change, which doctor lists for operator context.
    Deployment,
    /// A project change, which doctor lists for operator context.
    Project,
    /// A Responsible AI policy change.
    RaiPolicy,
}

/// One grouped Activity Log operation shown by `gmcli doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzureChangeRecord {
    pub operation: String,
    pub resource_id: String,
    pub event_timestamp: String,
    pub status: String,
    pub kind: AzureChangeKind,
}

#[derive(Debug)]
pub(crate) struct HistoryAssessment {
    pub(crate) findings: Vec<String>,
    pub(crate) records: Vec<AzureChangeRecord>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct HistoryReadRange {
    pub(crate) start: SystemTime,
    pub(crate) end: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum OperationKey {
    Operation(String),
    Correlation(String),
    Event(usize),
}

#[derive(Debug, Clone)]
struct GroupEvent {
    operation: String,
    resource_id: String,
    kind: AzureChangeKind,
    status: Option<String>,
    timestamp: Option<String>,
}

struct FindingContext<'a> {
    provider: AzureProvider,
    window: Duration,
    resource_group: &'a str,
    now: SystemTime,
}

pub(crate) fn doctor_read_range(now: SystemTime) -> HistoryReadRange {
    HistoryReadRange {
        start: now.checked_sub(DOCTOR_LOOKBACK).unwrap_or(UNIX_EPOCH),
        end: now,
    }
}

pub(crate) async fn read_activity_log(
    verifier: &AzureVerifier,
    config: &AzureVerifyConfig,
    endpoint: &AzureEndpoint,
    range: HistoryReadRange,
) -> PagedRead<ActivityEvent> {
    let url = activity_log_url(verifier, config, range);
    let mut read = verifier
        .fetch_paged::<ActivityLogPage>(
            config,
            endpoint,
            url,
            "Azure Activity Log",
            ArmRequestClass::ChangeHistory,
        )
        .await;
    if let Some(error) = read.failure.take() {
        read.failure = Some(activity_log_error_context(error, config));
    }
    read
}

fn activity_log_url(
    verifier: &AzureVerifier,
    config: &AzureVerifyConfig,
    range: HistoryReadRange,
) -> String {
    let start = format_utc_timestamp(range.start);
    let end = format_utc_timestamp(range.end);
    let filter = format!(
        "eventTimestamp ge '{start}' and eventTimestamp le '{end}' and resourceGroupName eq '{}'",
        config.resource_group
    );
    let collection_url = format!(
        "{}/subscriptions/{}/providers/Microsoft.Insights/eventtypes/management/values",
        verifier.management_base,
        encode_path_segment(&config.subscription_id),
    );
    format!(
        concat!("{}?api-version={}&$filter={}", "&$select={}"),
        collection_url,
        ACTIVITY_LOG_API_VERSION,
        encode_path_segment(&filter),
        ACTIVITY_LOG_SELECT,
    )
}

fn activity_log_error_context(error: anyhow::Error, config: &AzureVerifyConfig) -> anyhow::Error {
    let forbidden = error.chain().any(|cause| {
        cause
            .downcast_ref::<AzureHttpStatusError>()
            .is_some_and(|status| {
                status.label == "Azure Activity Log" && status.status == StatusCode::FORBIDDEN
            })
    });
    if forbidden {
        error.context(format!(
            concat!(
                "Activity Log access requires Microsoft.Insights/eventtypes/values/read; ",
                "grant `Reader` (or `Monitoring Reader`) on the resource group\n",
                "  az role assignment create --assignee '{}' --role Reader --scope ",
                "'/subscriptions/{}/resourceGroups/{}'",
            ),
            config.client_id, config.subscription_id, config.resource_group,
        ))
    } else {
        error
    }
}

pub(crate) fn assess_events(
    events: Vec<ActivityEvent>,
    provider: AzureProvider,
    account_id: &str,
    gate_cutoff: SystemTime,
    window: Duration,
    resource_group: &str,
) -> HistoryAssessment {
    let cutoff = timestamp_prefix(&format_utc_timestamp(gate_cutoff)).unwrap_or(i64::MIN);
    let now = SystemTime::now();
    let mut groups = BTreeMap::<OperationKey, Vec<GroupEvent>>::new();
    for (index, event) in events.into_iter().enumerate() {
        add_event_to_groups(&mut groups, event, index, provider, account_id);
    }
    finish_groups(groups, provider, cutoff, window, resource_group, now)
}

fn add_event_to_groups(
    groups: &mut BTreeMap<OperationKey, Vec<GroupEvent>>,
    event: ActivityEvent,
    index: usize,
    provider: AzureProvider,
    account_id: &str,
) {
    let Some(resource_id) = event.resource_id.as_deref() else {
        return;
    };
    if !resource_belongs_to_account(resource_id, account_id) {
        return;
    }
    let Some((operation, kind)) = classify_event(&event, provider) else {
        return;
    };
    let key = operation_key(&event, index);
    groups.entry(key).or_default().push(GroupEvent {
        operation,
        resource_id: resource_id.to_owned(),
        kind,
        status: event.status.and_then(|status| status.value),
        timestamp: event.event_timestamp,
    });
}

fn operation_key(event: &ActivityEvent, index: usize) -> OperationKey {
    if let Some(operation_id) = event.operation_id.as_deref().filter(|id| !id.is_empty()) {
        OperationKey::Operation(operation_id.to_owned())
    } else if let Some(correlation_id) = event.correlation_id.as_deref().filter(|id| !id.is_empty())
    {
        OperationKey::Correlation(correlation_id.to_owned())
    } else {
        OperationKey::Event(index)
    }
}

fn classify_event(
    event: &ActivityEvent,
    provider: AzureProvider,
) -> Option<(String, AzureChangeKind)> {
    let operation = event
        .authorization
        .as_ref()
        .and_then(|authorization| authorization.action.as_ref())
        .or_else(|| {
            event
                .operation_name
                .as_ref()
                .and_then(|name| name.value.as_ref())
        })?;
    classify_operation(operation, provider).map(|kind| (operation.clone(), kind))
}

fn classify_operation(operation: &str, provider: AzureProvider) -> Option<AzureChangeKind> {
    let operation = operation.to_ascii_lowercase();
    if matches!(
        operation.as_str(),
        "microsoft.insights/diagnosticsettings/write"
            | "microsoft.insights/diagnosticsettings/delete"
            | "microsoft.cognitiveservices/accounts/write"
            | "microsoft.cognitiveservices/accounts/connections/write"
            | "microsoft.cognitiveservices/accounts/connections/delete"
            | "microsoft.cognitiveservices/accounts/capabilityhosts/write"
            | "microsoft.cognitiveservices/accounts/capabilityhosts/delete"
            | "microsoft.cognitiveservices/accounts/projects/connections/write"
            | "microsoft.cognitiveservices/accounts/projects/connections/delete"
            | "microsoft.cognitiveservices/accounts/projects/capabilityhosts/write"
            | "microsoft.cognitiveservices/accounts/projects/capabilityhosts/delete"
    ) {
        return Some(AzureChangeKind::CaptureSetting);
    }
    if matches!(
        operation.as_str(),
        "microsoft.cognitiveservices/accounts/raipolicies/write"
            | "microsoft.cognitiveservices/accounts/raipolicies/delete"
    ) {
        return Some(if provider == AzureProvider::OpenAi {
            AzureChangeKind::CaptureSetting
        } else {
            AzureChangeKind::RaiPolicy
        });
    }
    classify_informational_operation(&operation)
}

fn classify_informational_operation(operation: &str) -> Option<AzureChangeKind> {
    if matches!(
        operation,
        "microsoft.cognitiveservices/accounts/deployments/write"
            | "microsoft.cognitiveservices/accounts/deployments/delete"
    ) {
        Some(AzureChangeKind::Deployment)
    } else if matches!(
        operation,
        "microsoft.cognitiveservices/accounts/projects/write"
            | "microsoft.cognitiveservices/accounts/projects/delete"
    ) {
        Some(AzureChangeKind::Project)
    } else {
        None
    }
}

fn resource_belongs_to_account(resource_id: &str, account_id: &str) -> bool {
    resource_id.eq_ignore_ascii_case(account_id)
        || resource_id
            .get(..account_id.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(account_id))
            && resource_id
                .get(account_id.len()..)
                .is_some_and(|suffix| suffix.starts_with('/'))
}

fn finish_groups(
    groups: BTreeMap<OperationKey, Vec<GroupEvent>>,
    provider: AzureProvider,
    cutoff: i64,
    window: Duration,
    resource_group: &str,
    now: SystemTime,
) -> HistoryAssessment {
    let context = FindingContext {
        provider,
        window,
        resource_group,
        now,
    };
    let mut assessment = HistoryAssessment {
        findings: Vec::new(),
        records: Vec::new(),
    };
    for events in groups.into_values() {
        if group_failed(&events) {
            continue;
        }
        let (representative, status, timestamp, latest_timestamp) = summarize_group(&events);
        if representative.kind == AzureChangeKind::CaptureSetting
            && group_is_inside(&events, cutoff)
        {
            let clear_timestamp = if group_has_unknown_timestamp(&events) {
                None
            } else {
                latest_timestamp.as_deref()
            };
            assessment.findings.push(finding_text(
                &representative,
                &status,
                timestamp.as_deref(),
                clear_timestamp,
                &context,
            ));
        } else {
            assessment.records.push(AzureChangeRecord {
                operation: representative.operation,
                resource_id: representative.resource_id,
                event_timestamp: timestamp.unwrap_or_else(|| "unknown".to_owned()),
                status,
                kind: representative.kind,
            });
        }
    }
    assessment.records.sort_by(|left, right| {
        timestamp_prefix(&right.event_timestamp).cmp(&timestamp_prefix(&left.event_timestamp))
    });
    assessment
}

fn group_failed(events: &[GroupEvent]) -> bool {
    events.iter().any(|event| {
        event
            .status
            .as_deref()
            .is_some_and(|status| status.eq_ignore_ascii_case("failed"))
    })
}

fn summarize_group(events: &[GroupEvent]) -> (GroupEvent, String, Option<String>, Option<String>) {
    let representative = events
        .iter()
        .filter_map(|event| timestamp_prefix(event.timestamp.as_deref()?).map(|ts| (ts, event)))
        .min_by_key(|(timestamp, _)| *timestamp)
        .map_or_else(|| events[0].clone(), |(_, event)| event.clone());
    let latest = events
        .iter()
        .filter_map(|event| timestamp_prefix(event.timestamp.as_deref()?).map(|ts| (ts, event)))
        .max_by_key(|(timestamp, _)| *timestamp)
        .map_or(&events[0], |(_, event)| event);
    let timestamp = representative.timestamp.clone();
    let latest_timestamp = latest.timestamp.clone();
    let status = latest
        .status
        .clone()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    (representative, status, timestamp, latest_timestamp)
}

fn group_has_unknown_timestamp(events: &[GroupEvent]) -> bool {
    events.iter().any(|event| {
        event
            .timestamp
            .as_deref()
            .and_then(timestamp_prefix)
            .is_none()
    })
}

fn group_is_inside(events: &[GroupEvent], cutoff: i64) -> bool {
    events.iter().any(|event| {
        event
            .timestamp
            .as_deref()
            .and_then(timestamp_prefix)
            .is_none_or(|timestamp| timestamp >= cutoff)
    })
}

fn finding_text(
    event: &GroupEvent,
    status: &str,
    timestamp: Option<&str>,
    clear_timestamp: Option<&str>,
    context: &FindingContext<'_>,
) -> String {
    let window_text = format_window(context.window);
    let time = timestamp.unwrap_or("unknown");
    let clear_time = clear_timestamp.and_then(timestamp_prefix).map_or_else(
        || "unknown because the recorded timestamp is unavailable".to_owned(),
        |seconds| format_utc_timestamp(system_time_from_seconds(seconds) + context.window),
    );
    let check_time = format_utc_timestamp(context.now + context.window);
    let clear_note = if clear_timestamp.is_some() {
        format!(
            "It is no longer reported after {clear_time} if no further matching change is recorded."
        )
    } else {
        format!(
            "A clear time cannot be calculated from this entry; recheck after {check_time} \
             and review the Activity Log record."
        )
    };
    format!(
        concat!(
            "{} change history: the Activity Log records {} on {} at {} (status {}). ",
            "This capture-setting record falls within the last {} and fails verification. ",
            "{} Review it with `az monitor activity-log list --resource-group {} --offset 1h`."
        ),
        context.provider.label(),
        event.operation,
        event.resource_id,
        time,
        status,
        window_text,
        clear_note,
        context.resource_group,
    )
}

fn format_window(window: Duration) -> String {
    let minutes = window.as_secs() / 60;
    let seconds = window.as_secs() % 60;
    if seconds == 0 {
        format!("{minutes} minutes")
    } else {
        format!("{minutes} minutes and {seconds} seconds")
    }
}

fn timestamp_prefix(timestamp: &str) -> Option<i64> {
    let prefix = timestamp.get(..19)?;
    parse_timestamp_seconds(prefix)
}

fn parse_timestamp_seconds(timestamp: &str) -> Option<i64> {
    let bytes = timestamp.as_bytes();
    if bytes.len() != 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = i64::from(parse_digits(&bytes[0..4])?);
    let month = parse_digits(&bytes[5..7])?;
    let day = parse_digits(&bytes[8..10])?;
    let hour = parse_digits(&bytes[11..13])?;
    let minute = parse_digits(&bytes[14..16])?;
    let second = parse_digits(&bytes[17..19])?;
    if day == 0 || day > days_in_month(year, month)? || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    days_from_civil(year, month, day)?
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second))
}

fn parse_digits(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0_u32, |value, digit| {
        if digit.is_ascii_digit() {
            Some(value * 10 + u32::from(*digit - b'0'))
        } else {
            None
        }
    })
}

fn system_time_from_seconds(seconds: i64) -> SystemTime {
    let duration = Duration::from_secs(seconds.unsigned_abs());
    if seconds.is_negative() {
        UNIX_EPOCH - duration
    } else {
        UNIX_EPOCH + duration
    }
}

pub(crate) fn format_utc_timestamp(time: SystemTime) -> String {
    let seconds = epoch_seconds(time);
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = day_seconds / 3_600;
    let minute = day_seconds % 3_600 / 60;
    let second = day_seconds % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn epoch_seconds(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(error) => {
            let duration = error.duration();
            let seconds = duration
                .as_secs()
                .saturating_add(u64::from(duration.subsec_nanos() > 0));
            i64::try_from(seconds).unwrap_or(i64::MAX).saturating_neg()
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests intentionally fail hard on invalid test fixtures"
)]
mod tests {
    use super::*;

    const ACCOUNT_ID: &str =
        "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/acct";

    fn event(value: serde_json::Value) -> ActivityEvent {
        serde_json::from_value(value).expect("Activity Log fixture parses")
    }

    fn timestamp_ago(seconds: u64) -> String {
        format_utc_timestamp(SystemTime::now() - Duration::from_secs(seconds))
    }

    #[test]
    fn utc_timestamp_round_trips_the_arm_date_helpers() {
        let dates = [(1970, 1, 1), (2000, 2, 29), (2024, 2, 29), (2100, 3, 1)];
        for (year, month, day) in dates {
            let days = days_from_civil(year, month, day).expect("date is supported");
            assert_eq!(civil_from_days(days), (year, month, day));
        }
    }

    #[test]
    fn utc_timestamp_formats_the_epoch_and_leap_day() {
        assert_eq!(format_utc_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let leap_day = days_from_civil(2024, 2, 29).expect("leap date") * 86_400;
        assert_eq!(
            format_utc_timestamp(system_time_from_seconds(leap_day)),
            "2024-02-29T00:00:00Z"
        );
        assert_eq!(days_in_month(2000, 2), Some(29));
        assert_eq!(days_in_month(2024, 2), Some(29));
        assert_eq!(days_in_month(1900, 2), Some(28));
    }

    #[test]
    fn invalid_timestamps_are_not_parsed_as_gate_cutoffs() {
        assert_eq!(timestamp_prefix("2024-02-30T00:00:00Z"), None);
        assert_eq!(timestamp_prefix("not-a-timestamp"), None);
        assert_eq!(
            timestamp_prefix("2024-02-29T00:00:00.123Z"),
            Some(1_709_164_800)
        );
    }

    #[test]
    fn failed_operations_are_ignored_and_started_operations_count() {
        let failed_time = timestamp_ago(300);
        let started_time = timestamp_ago(120);
        let events = vec![
            event(serde_json::json!({
                "authorization": {
                    "action": "Microsoft.CognitiveServices/accounts/connections/write"
                },
                "operationId": "failed",
                "resourceId": format!("{ACCOUNT_ID}/connections/a"),
                "status": {"value": "Failed"},
                "eventTimestamp": failed_time,
            })),
            event(serde_json::json!({
                "authorization": {
                    "action": "Microsoft.CognitiveServices/accounts/connections/write"
                },
                "operationId": "started",
                "resourceId": format!("{ACCOUNT_ID}/connections/b"),
                "status": {"value": "Started"},
                "eventTimestamp": started_time,
            })),
        ];
        let cutoff = SystemTime::now() - Duration::from_secs(60 * 60);
        let result = assess_events(
            events,
            AzureProvider::Foundry,
            ACCOUNT_ID,
            cutoff,
            Duration::from_secs(60 * 60),
            "rg",
        );

        assert_eq!(result.findings.len(), 1);
        assert!(result.findings[0].contains("Started"));
        assert!(result.findings[0].contains("connections/b"));
    }

    #[test]
    fn unrelated_resources_and_prefix_siblings_are_ignored() {
        let timestamp = timestamp_ago(120);
        let events: Vec<_> = [
            concat!(
                "/subscriptions/sub/resourceGroups/rg/providers/",
                "Microsoft.CognitiveServices/accounts/other-acct"
            ),
            concat!(
                "/subscriptions/sub/resourceGroups/rg/providers/",
                "Microsoft.CognitiveServices/accounts/acct2"
            ),
        ]
        .into_iter()
        .map(|resource_id| {
            event(serde_json::json!({
                "authorization": {"action": "Microsoft.Insights/diagnosticSettings/write"},
                "resourceId": resource_id,
                "eventTimestamp": &timestamp,
            }))
        })
        .collect();
        let cutoff = SystemTime::now() - Duration::from_secs(60 * 60);
        let result = assess_events(
            events,
            AzureProvider::OpenAi,
            ACCOUNT_ID,
            cutoff,
            Duration::from_secs(60 * 60),
            "rg",
        );

        assert_eq!(result.findings.len(), 0);
        assert_eq!(result.records.len(), 0);
    }

    #[test]
    fn deployments_are_informational_and_foundry_rai_policies_are_listed() {
        let first_time = timestamp_ago(120);
        let second_time = timestamp_ago(60);
        let events = vec![
            event(serde_json::json!({
                "authorization": {
                    "action": "Microsoft.CognitiveServices/accounts/deployments/write"
                },
                "operationId": "deployment",
                "resourceId": format!("{ACCOUNT_ID}/deployments/d"),
                "status": {"value": "Succeeded"},
                "eventTimestamp": first_time,
            })),
            event(serde_json::json!({
                "authorization": {
                    "action": "Microsoft.CognitiveServices/accounts/raiPolicies/delete"
                },
                "operationId": "rai",
                "resourceId": format!("{ACCOUNT_ID}/raiPolicies/p"),
                "status": {"value": "Succeeded"},
                "eventTimestamp": second_time,
            })),
        ];
        let cutoff = SystemTime::now() - Duration::from_secs(60 * 60);
        let result = assess_events(
            events,
            AzureProvider::Foundry,
            ACCOUNT_ID,
            cutoff,
            Duration::from_secs(60 * 60),
            "rg",
        );

        assert_eq!(result.findings.len(), 0);
        assert_eq!(result.records.len(), 2);
        assert!(result
            .records
            .iter()
            .any(|record| record.kind == AzureChangeKind::Deployment));
        assert!(result
            .records
            .iter()
            .any(|record| record.kind == AzureChangeKind::RaiPolicy));
    }

    #[test]
    fn events_with_one_operation_id_use_its_earliest_time_and_final_status() {
        let earliest = timestamp_ago(300);
        let latest = timestamp_ago(120);
        let events = vec![
            event(serde_json::json!({
                "authorization": {
                    "action": "Microsoft.CognitiveServices/accounts/connections/write"
                },
                "operationId": "shared-operation",
                "resourceId": format!("{ACCOUNT_ID}/connections/a"),
                "status": {"value": "Started"},
                "eventTimestamp": earliest,
            })),
            event(serde_json::json!({
                "operationName": {
                    "value": "Microsoft.CognitiveServices/accounts/connections/write"
                },
                "operationId": "shared-operation",
                "resourceId": format!("{ACCOUNT_ID}/connections/a"),
                "status": {"value": "Succeeded"},
                "eventTimestamp": latest,
            })),
        ];
        let window = Duration::from_secs(60 * 60);
        let cutoff = SystemTime::now() - window;
        let result = assess_events(
            events,
            AzureProvider::Foundry,
            ACCOUNT_ID,
            cutoff,
            window,
            "rg",
        );

        let expected_clear_time = format_utc_timestamp(
            system_time_from_seconds(
                timestamp_prefix(&latest).expect("latest event timestamp parses"),
            ) + window,
        );
        assert_eq!(result.findings.len(), 1);
        assert!(result.findings[0].contains(&earliest));
        assert!(result.findings[0].contains("status Succeeded"));
        assert!(result.findings[0].contains(&format!("after {expected_clear_time}")));
    }

    #[test]
    fn an_unparseable_event_time_is_counted_inside_the_gate_range() {
        let event = event(serde_json::json!({
            "authorization": {"action": "Microsoft.CognitiveServices/accounts/connections/write"},
            "resourceId": format!("{ACCOUNT_ID}/connections/a"),
            "status": {"value": "Accepted"},
        }));
        let result = assess_events(
            vec![event],
            AzureProvider::Foundry,
            ACCOUNT_ID,
            SystemTime::now() - Duration::from_secs(60 * 60),
            Duration::from_secs(60 * 60),
            "rg",
        );

        assert_eq!(result.findings.len(), 1);
        assert!(result.findings[0].contains("at unknown"));
        assert!(result.findings[0].contains("clear time cannot be calculated"));
    }
}
