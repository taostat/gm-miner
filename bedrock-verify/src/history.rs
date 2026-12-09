//! `CloudTrail` account change-history reads for the Bedrock verifier.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use tokio::time::{sleep, timeout_at, Instant, Instant as TokioInstant};

use crate::{
    error::{classify, VerificationError},
    BedrockCredentials, BedrockVerifier, VerificationFailureKind,
};

const BEDROCK_EVENT_SOURCE: &str = "bedrock.amazonaws.com";
const ORGANIZATIONS_EVENT_SOURCE: &str = "organizations.amazonaws.com";
const ACCOUNT_MANAGEMENT_EVENT_SOURCE: &str = "account.amazonaws.com";
const ORGANIZATIONS_REGION: &str = "us-east-1";
const ACCOUNT_MANAGEMENT_REGION: &str = "us-east-1";
const MAX_RESULTS: u8 = 50;
const REGION_LIST_MAX_RESULTS: u8 = 50;
const REGION_LIST_MAX_PAGES: usize = 20;
pub(super) const MAX_PAGES: usize = 20;
const CLOUDTRAIL_EVENT_HISTORY_RETENTION: Duration = Duration::from_hours(2_160);
const REGION_LIFECYCLE_LEAD_MARGIN: Duration = Duration::from_hours(168);
const DOCTOR_LOOKBACK: Duration = Duration::from_secs(
    CLOUDTRAIL_EVENT_HISTORY_RETENTION.as_secs() - REGION_LIFECYCLE_LEAD_MARGIN.as_secs(),
);
const VERIFY_OVERLAP: Duration = Duration::from_mins(15);
const MIN_REQUEST_INTERVAL: Duration = Duration::from_millis(500);
const THROTTLE_BACKOFF: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];
const HISTORY_DEADLINE: Duration = Duration::from_secs(30);
const HISTORY_REQUEST_BUDGET: usize = 256;
const CLOUDTRAIL_TARGET: &str =
    "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents";

#[derive(Clone, Copy)]
pub(super) struct HistoryBudgetLimits {
    pub(super) deadline: Duration,
    pub(super) max_requests: usize,
}

const HISTORY_BUDGET: HistoryBudgetLimits = HistoryBudgetLimits {
    deadline: HISTORY_DEADLINE,
    max_requests: HISTORY_REQUEST_BUDGET,
};

struct HistoryBudget {
    deadline: Arc<TokioInstant>,
    max_requests: usize,
    requests_started: Arc<AtomicUsize>,
    exceeded: AtomicBool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RegionOptInStatus {
    Enabled,
    EnabledByDefault,
    Disabled,
    Enabling,
    Disabling,
}

impl RegionOptInStatus {
    fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled | Self::EnabledByDefault)
    }

    fn requires_opt_in_history(self) -> bool {
        !matches!(self, Self::EnabledByDefault)
    }

    fn is_in_progress(self) -> bool {
        matches!(self, Self::Enabling | Self::Disabling)
    }
}

struct AccountRegion {
    name: String,
    opt_in_status: RegionOptInStatus,
}

#[derive(Default)]
struct RegionOptInHistory {
    changed_regions: HashSet<String>,
    uncovered_regions: HashSet<String>,
    failures: Vec<BedrockHistoryReadError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockHistoryEvent {
    pub check: &'static str,
    pub timestamp: String,
    pub region: String,
    pub event_name: String,
    pub caller_arn: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockHistoryReadError {
    pub message: String,
    pub fix: String,
    pub kind: VerificationFailureKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockHistoryAudit {
    pub region: String,
    pub findings: Vec<BedrockHistoryEvent>,
    pub informational: Vec<BedrockHistoryEvent>,
    pub read_errors: Vec<BedrockHistoryReadError>,
}

/// Results from one `verify_since` call. Organizations history is not part of
/// this gate; its lookup is shown by `audit_history` as incomplete information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockHistoryPoll {
    pub lookup_count: usize,
    pub informational: Vec<String>,
}

/// Results from one complete doctor history audit across the supplied regions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockHistoryAuditReport {
    pub audits: Vec<BedrockHistoryAudit>,
    pub organization_events: Vec<BedrockHistoryEvent>,
    pub informational: Vec<String>,
    pub lookup_count: usize,
}

impl std::ops::Deref for BedrockHistoryAuditReport {
    type Target = [BedrockHistoryAudit];

    fn deref(&self) -> &Self::Target {
        &self.audits
    }
}

impl BedrockHistoryAudit {
    fn new(region: &str) -> Self {
        Self {
            region: region.to_owned(),
            findings: Vec::new(),
            informational: Vec::new(),
            read_errors: Vec::new(),
        }
    }

    #[must_use]
    pub fn passed(&self) -> bool {
        self.findings.is_empty() && self.read_errors.is_empty()
    }

    fn into_result(self) -> anyhow::Result<()> {
        let mut messages = self.findings.iter().map(format_finding).collect::<Vec<_>>();
        messages.extend(self.read_errors.iter().map(format_read_error));
        if messages.is_empty() {
            return Ok(());
        }
        if self.findings.is_empty()
            && self
                .read_errors
                .iter()
                .all(|error| error.kind == VerificationFailureKind::Transient)
        {
            return Err(VerificationError::Incomplete(messages.join("\n")).into());
        }
        Err(VerificationError::Findings(messages.join("\n")).into())
    }
}

#[derive(Clone, Copy)]
pub(super) struct HistoryRange {
    pub(super) start: SystemTime,
    pub(super) end: SystemTime,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EventScope {
    Regional,
    BedrockAccountWide,
    Organizations,
    RegionOptInHistory,
}

#[derive(Clone, Copy)]
struct EventRule {
    source: &'static str,
    name: &'static str,
    check: &'static str,
    scope: EventScope,
    behavior: EventBehavior,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EventBehavior {
    Finding,
    Informational,
    LoggingConfiguration,
    AccountRetention,
    TrustedAccessEnrollment,
    DefaultProject,
    RegionOptInHistory,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EventDisposition {
    Finding,
    Informational,
    Ignore,
}

struct ParsedEvent {
    record: BedrockHistoryEvent,
    disposition: EventDisposition,
}

struct LookupPage {
    events: Vec<ParsedEvent>,
    next_token: Option<String>,
    failure: Option<VerificationError>,
}

#[derive(Default)]
struct HistoryRead {
    events: Vec<ParsedEvent>,
    failure: Option<BedrockHistoryReadError>,
    not_covered_region: Option<String>,
}

#[derive(Default)]
struct RequestPacer {
    last_request: Option<Instant>,
}

impl HistoryBudget {
    fn new(limits: HistoryBudgetLimits) -> Self {
        Self {
            deadline: Arc::new(TokioInstant::now() + limits.deadline),
            max_requests: limits.max_requests,
            requests_started: Arc::new(AtomicUsize::new(0)),
            exceeded: AtomicBool::new(false),
        }
    }

    fn informational_phase(&self) -> Self {
        Self {
            deadline: Arc::clone(&self.deadline),
            max_requests: self.max_requests,
            requests_started: Arc::clone(&self.requests_started),
            exceeded: AtomicBool::new(false),
        }
    }

    fn reserve_request(&self) -> Result<(), VerificationError> {
        if TokioInstant::now() >= *self.deadline {
            self.exceeded.store(true, Ordering::Release);
            return Err(history_budget_error());
        }
        let mut current = self.requests_started.load(Ordering::Acquire);
        loop {
            if current >= self.max_requests {
                self.exceeded.store(true, Ordering::Release);
                return Err(history_budget_error());
            }
            match self.requests_started.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        Ok(())
    }

    async fn run<T>(
        &self,
        future: impl std::future::Future<Output = T>,
    ) -> Result<T, VerificationError> {
        if let Ok(result) = timeout_at(*self.deadline, future).await {
            Ok(result)
        } else {
            self.exceeded.store(true, Ordering::Release);
            Err(history_budget_error())
        }
    }

    fn was_exceeded(&self) -> bool {
        self.exceeded.load(Ordering::Acquire)
    }
}

fn history_budget_error() -> VerificationError {
    VerificationError::Incomplete(
        "the overall CloudTrail history request or deadline budget was exceeded".to_owned(),
    )
}

fn parse_account_regions(
    body: &[u8],
    seen_regions: &mut HashSet<String>,
) -> Result<(Vec<AccountRegion>, Option<String>), VerificationError> {
    let response: Value =
        serde_json::from_slice(body).map_err(|_| VerificationError::AccountRegionListMalformed)?;
    let response = response
        .as_object()
        .ok_or(VerificationError::AccountRegionListMalformed)?;
    let regions = response
        .get("Regions")
        .and_then(Value::as_array)
        .ok_or(VerificationError::AccountRegionListMalformed)?;
    let next_token = match response.get("NextToken") {
        None | Some(Value::Null) => None,
        Some(Value::String(token)) if !token.is_empty() => Some(token.clone()),
        Some(_) => return Err(VerificationError::AccountRegionListMalformed),
    };
    let mut parsed = Vec::with_capacity(regions.len());
    for region in regions {
        let region = region
            .as_object()
            .ok_or(VerificationError::AccountRegionListMalformed)?;
        let name = region
            .get("RegionName")
            .and_then(Value::as_str)
            .filter(|name| super::valid_region(name))
            .ok_or(VerificationError::AccountRegionListMalformed)?
            .to_owned();
        if !seen_regions.insert(name.clone()) {
            return Err(VerificationError::AccountRegionListMalformed);
        }
        let opt_in_status = match region.get("RegionOptStatus").and_then(Value::as_str) {
            Some("ENABLED") => RegionOptInStatus::Enabled,
            Some("ENABLED_BY_DEFAULT") => RegionOptInStatus::EnabledByDefault,
            Some("DISABLED") => RegionOptInStatus::Disabled,
            Some("ENABLING") => RegionOptInStatus::Enabling,
            Some("DISABLING") => RegionOptInStatus::Disabling,
            _ => return Err(VerificationError::AccountRegionListMalformed),
        };
        parsed.push(AccountRegion {
            name,
            opt_in_status,
        });
    }
    if parsed.is_empty() && next_token.is_some() {
        return Err(VerificationError::AccountRegionListMalformed);
    }
    Ok((parsed, next_token))
}

const EVENT_RULES: &[EventRule] = &[
    EventRule {
        source: BEDROCK_EVENT_SOURCE,
        name: "PutModelInvocationLoggingConfiguration",
        check: "C1",
        scope: EventScope::Regional,
        behavior: EventBehavior::LoggingConfiguration,
    },
    EventRule {
        source: BEDROCK_EVENT_SOURCE,
        name: "DeleteModelInvocationLoggingConfiguration",
        check: "C1",
        scope: EventScope::Regional,
        behavior: EventBehavior::Informational,
    },
    EventRule {
        source: BEDROCK_EVENT_SOURCE,
        name: "PutAccountDataRetention",
        check: "C2",
        scope: EventScope::Regional,
        behavior: EventBehavior::AccountRetention,
    },
    EventRule {
        source: BEDROCK_EVENT_SOURCE,
        name: "PutAccountDataRetentionStorage",
        check: "C3",
        scope: EventScope::Regional,
        behavior: EventBehavior::Finding,
    },
    EventRule {
        source: BEDROCK_EVENT_SOURCE,
        name: "DeleteAccountDataRetentionStorage",
        check: "C3",
        scope: EventScope::Regional,
        behavior: EventBehavior::Informational,
    },
    EventRule {
        source: BEDROCK_EVENT_SOURCE,
        name: "PutOrganizationDataRetentionStorage",
        check: "C3",
        scope: EventScope::Regional,
        behavior: EventBehavior::Finding,
    },
    EventRule {
        source: BEDROCK_EVENT_SOURCE,
        name: "PutTrustedAccessProgramAccountEnrollment",
        check: "C4",
        scope: EventScope::BedrockAccountWide,
        behavior: EventBehavior::TrustedAccessEnrollment,
    },
    EventRule {
        source: BEDROCK_EVENT_SOURCE,
        name: "PutTrustedAccessProgramOrganizationEnrollment",
        check: "C4",
        scope: EventScope::BedrockAccountWide,
        behavior: EventBehavior::Informational,
    },
    EventRule {
        source: BEDROCK_EVENT_SOURCE,
        name: "UpdateProject",
        check: "C5",
        scope: EventScope::Regional,
        behavior: EventBehavior::DefaultProject,
    },
    EventRule {
        source: BEDROCK_EVENT_SOURCE,
        name: "PutEnforcedGuardrailConfiguration",
        check: "C6",
        scope: EventScope::Regional,
        behavior: EventBehavior::Finding,
    },
    EventRule {
        source: BEDROCK_EVENT_SOURCE,
        name: "DeleteEnforcedGuardrailConfiguration",
        check: "C6",
        scope: EventScope::Regional,
        behavior: EventBehavior::Informational,
    },
    EventRule {
        source: ACCOUNT_MANAGEMENT_EVENT_SOURCE,
        name: "EnableRegion",
        check: "Region coverage",
        scope: EventScope::RegionOptInHistory,
        behavior: EventBehavior::RegionOptInHistory,
    },
    EventRule {
        source: ACCOUNT_MANAGEMENT_EVENT_SOURCE,
        name: "DisableRegion",
        check: "Region coverage",
        scope: EventScope::RegionOptInHistory,
        behavior: EventBehavior::RegionOptInHistory,
    },
    EventRule {
        source: ORGANIZATIONS_EVENT_SOURCE,
        name: "CreatePolicy",
        check: "C7",
        scope: EventScope::Organizations,
        behavior: EventBehavior::Informational,
    },
    EventRule {
        source: ORGANIZATIONS_EVENT_SOURCE,
        name: "UpdatePolicy",
        check: "C7",
        scope: EventScope::Organizations,
        behavior: EventBehavior::Informational,
    },
    EventRule {
        source: ORGANIZATIONS_EVENT_SOURCE,
        name: "AttachPolicy",
        check: "C7",
        scope: EventScope::Organizations,
        behavior: EventBehavior::Informational,
    },
    EventRule {
        source: ORGANIZATIONS_EVENT_SOURCE,
        name: "DetachPolicy",
        check: "C7",
        scope: EventScope::Organizations,
        behavior: EventBehavior::Informational,
    },
    EventRule {
        source: ORGANIZATIONS_EVENT_SOURCE,
        name: "DeletePolicy",
        check: "C7",
        scope: EventScope::Organizations,
        behavior: EventBehavior::Informational,
    },
    EventRule {
        source: ORGANIZATIONS_EVENT_SOURCE,
        name: "MoveAccount",
        check: "C7",
        scope: EventScope::Organizations,
        behavior: EventBehavior::Informational,
    },
    EventRule {
        source: ORGANIZATIONS_EVENT_SOURCE,
        name: "EnablePolicyType",
        check: "C7",
        scope: EventScope::Organizations,
        behavior: EventBehavior::Informational,
    },
    EventRule {
        source: ORGANIZATIONS_EVENT_SOURCE,
        name: "DisablePolicyType",
        check: "C7",
        scope: EventScope::Organizations,
        behavior: EventBehavior::Informational,
    },
];

impl BedrockVerifier {
    async fn list_account_regions(
        &self,
        credentials: &BedrockCredentials,
        budget: &HistoryBudget,
    ) -> Result<Vec<AccountRegion>, VerificationError> {
        let mut seen_regions = HashSet::new();
        let mut regions = Vec::new();
        let mut next_token = None::<String>;
        let mut seen_tokens = HashSet::new();
        for _ in 0..REGION_LIST_MAX_PAGES {
            let mut body = json!({"MaxResults":REGION_LIST_MAX_RESULTS});
            if let Some(token) = &next_token {
                body["NextToken"] = Value::String(token.clone());
            }
            let body = serde_json::to_vec(&body)
                .map_err(|_| VerificationError::AccountRegionListMalformed)?;
            budget.reserve_request()?;
            let response = budget
                .run(self.request(
                    credentials,
                    super::AwsRequest {
                        method: Method::POST,
                        url: account_management_endpoint(self)?,
                        signing_region: ACCOUNT_MANAGEMENT_REGION,
                        service: "account",
                        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                        body: &body,
                    },
                ))
                .await??;
            if !response.status.is_success() {
                return Err(super::http_error(
                    response.status,
                    &response.body,
                    true,
                    response.error_type.as_deref(),
                ));
            }
            let (page, page_token) = parse_account_regions(&response.body, &mut seen_regions)?;
            regions.extend(page);
            match page_token {
                None if regions.is_empty() => {
                    return Err(VerificationError::AccountRegionListMalformed);
                }
                None => return Ok(regions),
                Some(token) if seen_tokens.insert(token.clone()) => next_token = Some(token),
                Some(_) => return Err(VerificationError::AccountRegionListMalformed),
            }
        }
        Err(VerificationError::Incomplete(
            "AWS Account Management ListRegions reached the page limit".to_owned(),
        ))
    }

    async fn read_region_opt_in_history(
        &self,
        credentials: &BedrockCredentials,
        account_regions: &[AccountRegion],
        range: HistoryRange,
        pacer: &mut RequestPacer,
        budget: &HistoryBudget,
        lookup_count: &mut usize,
    ) -> RegionOptInHistory {
        let mut history = RegionOptInHistory::default();
        let opt_in_regions = account_regions
            .iter()
            .filter(|region| region.opt_in_status.requires_opt_in_history())
            .map(|region| region.name.clone())
            .collect::<HashSet<_>>();
        for region in account_regions {
            if region.opt_in_status.is_in_progress() {
                history.uncovered_regions.insert(region.name.clone());
            }
        }
        if opt_in_regions.is_empty() {
            return history;
        }

        for rule in rules_for_scope(EventScope::RegionOptInHistory) {
            if budget.was_exceeded() {
                history
                    .uncovered_regions
                    .extend(opt_in_regions.iter().cloned());
                break;
            }
            let mut read = self
                .read_events(
                    credentials,
                    ACCOUNT_MANAGEMENT_REGION,
                    rule,
                    range,
                    pacer,
                    budget,
                    lookup_count,
                )
                .await;
            if let Some(error) = &mut read.failure {
                history.failures.push(error.clone());
                history
                    .uncovered_regions
                    .extend(opt_in_regions.iter().cloned());
            }
            if read.not_covered_region.is_some() {
                history
                    .uncovered_regions
                    .extend(opt_in_regions.iter().cloned());
                history.failures.push(BedrockHistoryReadError {
                    message: format!(
                        "CloudTrail region opt-in history could not be read in {ACCOUNT_MANAGEMENT_REGION}"
                    ),
                    fix: format!(
                        "Check CloudTrail LookupEvents access in {ACCOUNT_MANAGEMENT_REGION}."
                    ),
                    kind: VerificationFailureKind::Transient,
                });
            }
            history
                .changed_regions
                .extend(read.events.into_iter().map(|event| event.record.region));
        }
        history
    }

    /// Audit `CloudTrail` history for the supplied Bedrock regions.
    ///
    /// Regional changes are read from the supplied regions. Account-wide
    /// Bedrock changes use the regions returned by Account Management `ListRegions`.
    /// Organizations events are returned as incomplete informational history.
    ///
    /// # Errors
    /// Returns an error when a supplied region is invalid.
    pub async fn audit_history(
        &self,
        credentials: &BedrockCredentials,
        regions: &[String],
    ) -> anyhow::Result<BedrockHistoryAuditReport> {
        self.audit_history_with_limits(credentials, regions, HISTORY_BUDGET)
            .await
    }

    #[expect(
        clippy::too_many_lines,
        reason = "required and informational reads share an overall deadline and request ceiling"
    )]
    pub(super) async fn audit_history_with_limits(
        &self,
        credentials: &BedrockCredentials,
        regions: &[String],
        limits: HistoryBudgetLimits,
    ) -> anyhow::Result<BedrockHistoryAuditReport> {
        let mut audits = Vec::new();
        for region in regions {
            if !super::valid_region(region) {
                return Err(VerificationError::InvalidRegion.into());
            }
            if !audits
                .iter()
                .any(|audit: &BedrockHistoryAudit| audit.region == *region)
            {
                audits.push(BedrockHistoryAudit::new(region));
            }
        }
        if audits.is_empty() {
            return Ok(BedrockHistoryAuditReport {
                audits,
                organization_events: Vec::new(),
                informational: Vec::new(),
                lookup_count: 0,
            });
        }

        let range = doctor_range(SystemTime::now());
        let budget = Arc::new(HistoryBudget::new(limits));
        let mut pacers = HashMap::<String, RequestPacer>::new();
        let mut report = BedrockHistoryAuditReport {
            audits,
            organization_events: Vec::new(),
            informational: vec![
                format!(
                    "CloudTrail history range requested: {:.3} through {:.3} Unix seconds UTC",
                    epoch_timestamp(range.start),
                    epoch_timestamp(range.end)
                ),
                "C7 Organizations history is informational and is not a complete record; current effective-policy status is checked separately.".to_owned(),
            ],
            lookup_count: 0,
        };
        let account_regions = match self.list_account_regions(credentials, &budget).await {
            Ok(regions) => regions,
            Err(error) => {
                let error = region_list_read_error(error);
                report.informational.push(format!(
                    "account region coverage could not be established: {}",
                    error.message
                ));
                for audit in &mut report.audits {
                    audit.read_errors.push(error.clone());
                }
                Vec::new()
            }
        };
        let account_region_status = account_regions
            .iter()
            .map(|region| (region.name.as_str(), region.opt_in_status))
            .collect::<HashMap<_, _>>();
        let organization_pacer = pacers
            .entry(ACCOUNT_MANAGEMENT_REGION.to_owned())
            .or_default();
        let opt_in_history = self
            .read_region_opt_in_history(
                credentials,
                &account_regions,
                region_lifecycle_range(range),
                organization_pacer,
                &budget,
                &mut report.lookup_count,
            )
            .await;
        let mut uncovered_regions = opt_in_history.uncovered_regions.clone();
        uncovered_regions.extend(opt_in_history.changed_regions.iter().cloned());
        for audit in &mut report.audits {
            audit
                .read_errors
                .extend(opt_in_history.failures.iter().cloned());
        }
        let regional_rules = rules_for_scope(EventScope::Regional)
            .filter(|rule| rule.behavior != EventBehavior::Informational)
            .collect::<Vec<_>>();
        for audit_index in 0..report.audits.len() {
            let region = report.audits[audit_index].region.clone();
            if !account_region_status.contains_key(region.as_str()) && !account_regions.is_empty() {
                uncovered_regions.insert(region.clone());
            }
            if account_region_status
                .get(region.as_str())
                .is_some_and(|status| !status.is_enabled())
            {
                continue;
            }
            for rule in &regional_rules {
                let pacer = pacers.entry(region.clone()).or_default();
                let read = self
                    .read_events(
                        credentials,
                        &region,
                        *rule,
                        range,
                        pacer,
                        &budget,
                        &mut report.lookup_count,
                    )
                    .await;
                if let Some(uncovered_region) = &read.not_covered_region {
                    uncovered_regions.insert(uncovered_region.clone());
                }
                let region_not_covered = read.not_covered_region.is_some();
                append_read(&mut report.audits[audit_index], read);
                if region_not_covered || budget.was_exceeded() {
                    break;
                }
            }
        }

        let account_wide_rules = rules_for_scope(EventScope::BedrockAccountWide)
            .filter(|rule| rule.behavior != EventBehavior::Informational)
            .collect::<Vec<_>>();
        let mut account_wide_reads = Vec::new();
        let work = account_regions.iter().map(|account_region| {
            let region = account_region.name.clone();
            let opt_in_status = account_region.opt_in_status;
            let pacer = pacers.remove(&region).unwrap_or_default();
            let account_wide_rules = account_wide_rules.clone();
            let budget = Arc::clone(&budget);
            async move {
                let mut pacer = pacer;
                let mut lookup_count = 0;
                let mut reads = Vec::new();
                if !opt_in_status.is_enabled() {
                    return (
                        region,
                        pacer,
                        lookup_count,
                        reads,
                        opt_in_status.is_in_progress(),
                    );
                }
                let mut uncovered = false;
                for rule in &account_wide_rules {
                    if budget.was_exceeded() {
                        break;
                    }
                    let mut read = self
                        .read_events(
                            credentials,
                            &region,
                            *rule,
                            range,
                            &mut pacer,
                            &budget,
                            &mut lookup_count,
                        )
                        .await;
                    if let Some(error) = &mut read.failure {
                        error.kind = VerificationFailureKind::Transient;
                    }
                    uncovered |= read.not_covered_region.is_some();
                    reads.push(read);
                }
                (region, pacer, lookup_count, reads, uncovered)
            }
        });
        for (region, pacer, lookup_count, reads, uncovered) in
            futures_util::future::join_all(work).await
        {
            report.lookup_count += lookup_count;
            pacers.insert(region.clone(), pacer);
            if uncovered {
                uncovered_regions.insert(region.clone());
            }
            account_wide_reads.extend(reads);
        }
        for audit in &mut report.audits {
            for read in &account_wide_reads {
                append_read(audit, clone_read(read));
            }
        }

        if !uncovered_regions.is_empty() {
            let regions = sorted_regions(uncovered_regions);
            let coverage_error = region_coverage_read_error(&regions, false);
            report.informational.extend(
                regions
                    .iter()
                    .map(|region| region_not_covered_message(region)),
            );
            for audit in &mut report.audits {
                audit.read_errors.push(coverage_error.clone());
            }
        }

        if budget.was_exceeded() {
            let error = history_budget_read_error();
            for audit in &mut report.audits {
                if !audit.read_errors.iter().any(|existing| {
                    existing
                        .message
                        .contains("history request or deadline budget")
                }) {
                    audit.read_errors.push(error.clone());
                }
            }
        }

        let informational_budget = Arc::new(budget.informational_phase());
        if budget.was_exceeded() {
            report.informational.push(
                "Informational CloudTrail history was skipped because required history did not complete."
                    .to_owned(),
            );
        } else {
            let regional_informational_rules = rules_for_scope(EventScope::Regional)
                .filter(|rule| rule.behavior == EventBehavior::Informational)
                .collect::<Vec<_>>();
            for audit_index in 0..report.audits.len() {
                if informational_budget.was_exceeded() {
                    break;
                }
                let region = report.audits[audit_index].region.clone();
                if account_region_status
                    .get(region.as_str())
                    .is_some_and(|status| !status.is_enabled())
                {
                    continue;
                }
                let pacer = pacers.entry(region.clone()).or_default();
                for rule in &regional_informational_rules {
                    if informational_budget.was_exceeded() {
                        break;
                    }
                    let mut lookup_count = 0;
                    let mut read = self
                        .read_events(
                            credentials,
                            &region,
                            *rule,
                            range,
                            pacer,
                            &informational_budget,
                            &mut lookup_count,
                        )
                        .await;
                    report.lookup_count += lookup_count;
                    let failure = read.failure.take();
                    let not_covered_region = read.not_covered_region.take();
                    append_read(&mut report.audits[audit_index], read);
                    if let Some(error) = failure {
                        report.informational.push(format!(
                            "{} regional history in {region} is informational and could not be read: {}",
                            rule.name,
                            format_read_error(&error)
                        ));
                    }
                    if not_covered_region.is_some() {
                        report.informational.push(format!(
                            "{} regional history is informational and could not be read in {region}.",
                            rule.name
                        ));
                    }
                }
            }

            let enrollment_rules = rules_for_scope(EventScope::BedrockAccountWide)
                .filter(|rule| rule.behavior == EventBehavior::Informational)
                .collect::<Vec<_>>();
            for account_region in &account_regions {
                if !account_region.opt_in_status.is_enabled() {
                    continue;
                }
                let region = account_region.name.as_str();
                let pacer = pacers.entry(region.to_owned()).or_default();
                for rule in &enrollment_rules {
                    if informational_budget.was_exceeded() {
                        break;
                    }
                    let mut lookup_count = 0;
                    let mut read = self
                        .read_events(
                            credentials,
                            region,
                            *rule,
                            range,
                            pacer,
                            &informational_budget,
                            &mut lookup_count,
                        )
                        .await;
                    report.lookup_count += lookup_count;
                    if let Some(error) = read.failure.take() {
                        report.informational.push(format!(
                            "C4 organization-enrollment history in {region} is informational and could not be read: {}",
                            format_read_error(&error)
                        ));
                    }
                    if read.not_covered_region.is_some() {
                        report.informational.push(format!(
                            "C4 organization-enrollment history is informational and could not be read in {region}."
                        ));
                    }
                    for audit in &mut report.audits {
                        append_read(audit, clone_read(&read));
                    }
                }
            }

            let organization_rules = rules_for_scope(EventScope::Organizations).collect::<Vec<_>>();
            let organization_pacer = pacers.entry(ORGANIZATIONS_REGION.to_owned()).or_default();
            let mut organizations_not_covered = false;
            for rule in organization_rules {
                if organizations_not_covered || informational_budget.was_exceeded() {
                    break;
                }
                let mut lookup_count = 0;
                let read = self
                    .read_events(
                        credentials,
                        ORGANIZATIONS_REGION,
                        rule,
                        range,
                        organization_pacer,
                        &informational_budget,
                        &mut lookup_count,
                    )
                    .await;
                report.lookup_count += lookup_count;
                if read.not_covered_region.is_some() {
                    organizations_not_covered = true;
                    report.informational.push(format!(
                    "C7 Organizations history could not be read in {ORGANIZATIONS_REGION}; the available record is incomplete."
                ));
                }
                if let Some(error) = read.failure {
                    report.informational.push(format!(
                    "C7 Organizations history lookup was unavailable: {}; the available record is incomplete.",
                    format_read_error(&error)
                ));
                }
                report
                    .organization_events
                    .extend(read.events.into_iter().map(|event| event.record));
            }
        }
        if informational_budget.was_exceeded() {
            report.informational.push(
                "Informational CloudTrail history was incomplete because its request or time limit was reached."
                    .to_owned(),
            );
        }
        Ok(report)
    }

    /// Verify regional and account-wide Bedrock history associated with an anchor.
    ///
    /// C7 Organizations history is not part of this gate. The current effective
    /// policy check remains the gate for C7.
    ///
    /// # Errors
    /// Returns a definitive error for a finding, future anchor, or malformed
    /// response, and a transient error when `CloudTrail` could not complete a read.
    pub async fn verify_since(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        anchor: SystemTime,
    ) -> anyhow::Result<BedrockHistoryPoll> {
        if !super::valid_region(region) {
            return Err(VerificationError::InvalidRegion.into());
        }
        self.verify_since_at(credentials, region, anchor, SystemTime::now())
            .await
    }

    pub(super) async fn verify_since_at(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        anchor: SystemTime,
        now: SystemTime,
    ) -> anyhow::Result<BedrockHistoryPoll> {
        self.verify_since_at_with_limits(credentials, region, anchor, now, HISTORY_BUDGET)
            .await
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one poll budget coordinates regional and account-wide history reads"
    )]
    pub(super) async fn verify_since_at_with_limits(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        anchor: SystemTime,
        now: SystemTime,
        limits: HistoryBudgetLimits,
    ) -> anyhow::Result<BedrockHistoryPoll> {
        let range = verify_range(anchor, now)?;
        let mut audit = BedrockHistoryAudit::new(region);
        let mut poll = BedrockHistoryPoll {
            lookup_count: 0,
            informational: Vec::new(),
        };
        let budget = Arc::new(HistoryBudget::new(limits));
        let mut pacers = HashMap::<String, RequestPacer>::new();
        let account_regions = match self.list_account_regions(credentials, &budget).await {
            Ok(regions) => regions,
            Err(error) => {
                audit.read_errors.push(region_list_read_error(error));
                Vec::new()
            }
        };
        let account_region_status = account_regions
            .iter()
            .map(|account_region| (account_region.name.as_str(), account_region.opt_in_status))
            .collect::<HashMap<_, _>>();
        let lifecycle_pacer = pacers
            .entry(ACCOUNT_MANAGEMENT_REGION.to_owned())
            .or_default();
        let mut opt_in_history = self
            .read_region_opt_in_history(
                credentials,
                &account_regions,
                region_lifecycle_range(range),
                lifecycle_pacer,
                &budget,
                &mut poll.lookup_count,
            )
            .await;
        for error in &mut opt_in_history.failures {
            error.kind = VerificationFailureKind::Transient;
        }
        audit
            .read_errors
            .extend(opt_in_history.failures.iter().cloned());
        let mut uncovered_regions = opt_in_history.uncovered_regions.clone();
        uncovered_regions.extend(opt_in_history.changed_regions.iter().cloned());
        if !account_regions.is_empty() && !account_region_status.contains_key(region) {
            uncovered_regions.insert(region.to_owned());
        }
        let regional_rules = rules_for_scope(EventScope::Regional)
            .filter(|rule| rule.behavior != EventBehavior::Informational)
            .collect::<Vec<_>>();
        let region_enabled = account_region_status
            .get(region)
            .is_none_or(|status| status.is_enabled());
        if region_enabled {
            for rule in &regional_rules {
                if budget.was_exceeded() {
                    break;
                }
                let pacer = pacers.entry(region.to_owned()).or_default();
                let read = self
                    .read_events(
                        credentials,
                        region,
                        *rule,
                        range,
                        pacer,
                        &budget,
                        &mut poll.lookup_count,
                    )
                    .await;
                if let Some(uncovered_region) = &read.not_covered_region {
                    uncovered_regions.insert(uncovered_region.clone());
                }
                let region_not_covered = read.not_covered_region.is_some();
                append_read(&mut audit, read);
                if region_not_covered || budget.was_exceeded() {
                    break;
                }
            }
        }

        let account_wide_rules = rules_for_scope(EventScope::BedrockAccountWide)
            .filter(|rule| rule.behavior != EventBehavior::Informational)
            .collect::<Vec<_>>();
        let work = account_regions.iter().map(|account_region| {
            let bedrock_region = account_region.name.clone();
            let opt_in_status = account_region.opt_in_status;
            let pacer = pacers.remove(&bedrock_region).unwrap_or_default();
            let account_wide_rules = account_wide_rules.clone();
            let budget = Arc::clone(&budget);
            async move {
                let mut pacer = pacer;
                let mut lookup_count = 0;
                let mut reads = Vec::new();
                if !opt_in_status.is_enabled() {
                    return (
                        bedrock_region,
                        lookup_count,
                        reads,
                        opt_in_status.is_in_progress(),
                    );
                }
                let mut uncovered = false;
                for rule in &account_wide_rules {
                    if budget.was_exceeded() {
                        break;
                    }
                    let mut read = self
                        .read_events(
                            credentials,
                            &bedrock_region,
                            *rule,
                            range,
                            &mut pacer,
                            &budget,
                            &mut lookup_count,
                        )
                        .await;
                    if let Some(error) = &mut read.failure {
                        error.kind = VerificationFailureKind::Transient;
                    }
                    uncovered |= read.not_covered_region.is_some();
                    reads.push(read);
                }
                (bedrock_region, lookup_count, reads, uncovered)
            }
        });
        for (bedrock_region, lookup_count, reads, uncovered) in
            futures_util::future::join_all(work).await
        {
            poll.lookup_count += lookup_count;
            if uncovered {
                uncovered_regions.insert(bedrock_region);
            }
            for read in reads {
                if let Some(uncovered_region) = &read.not_covered_region {
                    uncovered_regions.insert(uncovered_region.clone());
                }
                append_read(&mut audit, read);
            }
        }
        if !uncovered_regions.is_empty() {
            let regions = sorted_regions(uncovered_regions);
            poll.informational.extend(
                regions
                    .iter()
                    .map(|region| region_not_covered_message(region)),
            );
            audit
                .read_errors
                .push(region_coverage_read_error(&regions, true));
        }
        if budget.was_exceeded()
            && !audit
                .read_errors
                .iter()
                .any(|error| error.message.contains("history request or deadline budget"))
        {
            audit.read_errors.push(history_budget_read_error());
        }
        audit.into_result()?;
        Ok(poll)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one paginated read shares the budget, regional pacer, and lookup counter"
    )]
    async fn read_events(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        rule: EventRule,
        range: HistoryRange,
        pacer: &mut RequestPacer,
        budget: &HistoryBudget,
        lookup_count: &mut usize,
    ) -> HistoryRead {
        let mut result = HistoryRead::default();
        let mut next_token = None;
        let mut seen_tokens = HashSet::new();
        for _ in 0..MAX_PAGES {
            let body = match lookup_request_body(rule.name, range, next_token.as_deref()) {
                Ok(body) => body,
                Err(error) => {
                    result.failure = Some(history_read_error(error, region));
                    return result;
                }
            };
            let response = match self
                .lookup_page_with_retry(credentials, region, &body, pacer, budget, lookup_count)
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    if is_opt_in_required(&error) {
                        result.not_covered_region = Some(region.to_owned());
                        return result;
                    }
                    result.failure = Some(history_read_error(error, region));
                    return result;
                }
            };
            let page = match parse_lookup_page(&response.body, rule, region) {
                Ok(page) => page,
                Err(error) => {
                    result.failure = Some(history_read_error(error, region));
                    return result;
                }
            };
            let LookupPage {
                events,
                next_token: page_next_token,
                failure,
            } = page;
            result.events.extend(events);
            if let Some(error) = failure {
                result.failure = Some(history_read_error(error, region));
                return result;
            }
            match page_next_token {
                None => return result,
                Some(token) if !seen_tokens.insert(token.clone()) => {
                    result.failure = Some(history_read_error(
                        VerificationError::CloudTrailMalformed("repeated NextToken"),
                        region,
                    ));
                    return result;
                }
                Some(token) => next_token = Some(token),
            }
        }
        result.failure = Some(history_read_error(
            VerificationError::Incomplete(
                "CloudTrail history reached the per-event page limit".to_owned(),
            ),
            region,
        ));
        result
    }

    async fn lookup_page_with_retry(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        body: &[u8],
        pacer: &mut RequestPacer,
        budget: &HistoryBudget,
        lookup_count: &mut usize,
    ) -> Result<super::Response, VerificationError> {
        let mut retries = 0;
        loop {
            pacer.wait(budget).await?;
            *lookup_count = lookup_count.saturating_add(1);
            let response = budget
                .run(self.request(
                    credentials,
                    super::AwsRequest {
                        method: Method::POST,
                        url: cloudtrail_endpoint(self, region)?,
                        signing_region: region,
                        service: "cloudtrail",
                        headers: vec![
                            (
                                "content-type".to_owned(),
                                "application/x-amz-json-1.1".to_owned(),
                            ),
                            ("x-amz-target".to_owned(), CLOUDTRAIL_TARGET.to_owned()),
                        ],
                        body,
                    },
                ))
                .await??;
            if response.status.is_success() {
                return Ok(response);
            }
            let error = super::http_error(
                response.status,
                &response.body,
                false,
                response.error_type.as_deref(),
            );
            if !is_throttling(&error) || retries >= THROTTLE_BACKOFF.len() {
                return Err(error);
            }
            budget.run(sleep(THROTTLE_BACKOFF[retries])).await?;
            retries += 1;
        }
    }
}

impl RequestPacer {
    async fn wait(&mut self, budget: &HistoryBudget) -> Result<(), VerificationError> {
        if let Some(last) = self.last_request {
            if let Some(next_allowed) = last.checked_add(MIN_REQUEST_INTERVAL) {
                let now = Instant::now();
                if next_allowed > now {
                    budget.run(sleep(next_allowed.duration_since(now))).await?;
                }
            }
        }
        budget.reserve_request()?;
        self.last_request = Some(Instant::now());
        Ok(())
    }
}

fn doctor_range(now: SystemTime) -> HistoryRange {
    HistoryRange {
        start: now.checked_sub(DOCTOR_LOOKBACK).unwrap_or(UNIX_EPOCH),
        end: now,
    }
}

fn region_lifecycle_range(range: HistoryRange) -> HistoryRange {
    HistoryRange {
        start: range
            .start
            .checked_sub(REGION_LIFECYCLE_LEAD_MARGIN)
            .unwrap_or(UNIX_EPOCH),
        end: range.end,
    }
}

pub(super) fn verify_range(
    anchor: SystemTime,
    now: SystemTime,
) -> Result<HistoryRange, VerificationError> {
    if anchor > now {
        return Err(VerificationError::CloudTrailFutureAnchor);
    }
    let start = anchor.checked_sub(VERIFY_OVERLAP).unwrap_or(UNIX_EPOCH);
    let oldest_supported = now.checked_sub(DOCTOR_LOOKBACK).unwrap_or(UNIX_EPOCH);
    if start < oldest_supported {
        return Err(VerificationError::CloudTrailAnchorUnavailable);
    }
    Ok(HistoryRange { start, end: now })
}

fn lookup_request_body(
    event_name: &str,
    range: HistoryRange,
    next_token: Option<&str>,
) -> Result<Vec<u8>, VerificationError> {
    let mut request = json!({
        "LookupAttributes": [{
            "AttributeKey": "EventName",
            "AttributeValue": event_name,
        }],
        "StartTime": epoch_timestamp(range.start),
        "EndTime": epoch_timestamp(range.end),
        "MaxResults": MAX_RESULTS,
    });
    if let Some(token) = next_token {
        request["NextToken"] = Value::String(token.to_owned());
    }
    serde_json::to_vec(&request)
        .map_err(|_| VerificationError::CloudTrailMalformed("request serialization"))
}

fn epoch_timestamp(time: SystemTime) -> f64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs_f64(),
        Err(_) => 0.0,
    }
}

fn cloudtrail_endpoint(
    verifier: &BedrockVerifier,
    region: &str,
) -> Result<reqwest::Url, VerificationError> {
    let base = verifier.endpoints.cloudtrail.as_deref().map_or_else(
        || format!("https://cloudtrail.{region}.amazonaws.com/"),
        str::to_owned,
    );
    super::endpoint(&base, "/", None)
}

fn account_management_endpoint(
    verifier: &BedrockVerifier,
) -> Result<reqwest::Url, VerificationError> {
    let base = verifier.endpoints.account.as_deref().map_or_else(
        || "https://account.us-east-1.amazonaws.com/".to_owned(),
        str::to_owned,
    );
    super::endpoint(&base, "/listRegions", None)
}

fn parse_lookup_page(
    body: &[u8],
    rule: EventRule,
    query_region: &str,
) -> Result<LookupPage, VerificationError> {
    let response: Value = serde_json::from_slice(body)
        .map_err(|_| VerificationError::CloudTrailMalformed("LookupEvents JSON"))?;
    let response = response
        .as_object()
        .ok_or(VerificationError::CloudTrailMalformed(
            "LookupEvents object",
        ))?;
    let events = response
        .get("Events")
        .and_then(Value::as_array)
        .ok_or(VerificationError::CloudTrailMalformed("missing Events"))?;
    let mut failure = None;
    let next_token = match response.get("NextToken") {
        None | Some(Value::Null) => None,
        Some(Value::String(token)) if !token.is_empty() => Some(token.clone()),
        Some(_) => {
            failure = Some(VerificationError::CloudTrailMalformed("invalid NextToken"));
            None
        }
    };
    let mut parsed = Vec::new();
    for event in events {
        match parse_cloudtrail_event(event, rule, query_region) {
            Ok(Some(event)) => parsed.push(event),
            Ok(None) => {}
            Err(error) => {
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
    }
    Ok(LookupPage {
        events: parsed,
        next_token,
        failure,
    })
}

fn parse_cloudtrail_event(
    event: &Value,
    rule: EventRule,
    query_region: &str,
) -> Result<Option<ParsedEvent>, VerificationError> {
    let event_source = event.get("EventSource").and_then(Value::as_str);
    if event_source.is_some_and(|source| !source.eq_ignore_ascii_case(rule.source)) {
        return Ok(None);
    }
    let event_name = event
        .get("EventName")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or(VerificationError::CloudTrailMalformed("missing EventName"))?;
    if event_name != rule.name {
        return Err(VerificationError::CloudTrailMalformed(
            "LookupEvents returned an unexpected EventName",
        ));
    }
    let timestamp = event
        .get("EventTime")
        .and_then(Value::as_number)
        .filter(|timestamp| {
            timestamp
                .as_f64()
                .is_some_and(|value| value.is_finite() && value >= 0.0)
        })
        .ok_or(VerificationError::CloudTrailMalformed("invalid EventTime"))?
        .to_string();
    let cloudtrail_event = event.get("CloudTrailEvent").and_then(Value::as_str).ok_or(
        VerificationError::CloudTrailMalformed("missing CloudTrailEvent"),
    )?;
    let detail: Value = serde_json::from_str(cloudtrail_event)
        .map_err(|_| VerificationError::CloudTrailMalformed("CloudTrailEvent JSON"))?;
    let detail = detail
        .as_object()
        .ok_or(VerificationError::CloudTrailMalformed(
            "CloudTrailEvent object",
        ))?;
    if event_source.is_none()
        && !embedded_event_source_matches(detail.get("eventSource"), rule.source)?
    {
        return Ok(None);
    }
    if rule.behavior != EventBehavior::RegionOptInHistory {
        if let Some(error_code) = detail.get("errorCode") {
            if let Value::String(error_code) = error_code {
                if !error_code.is_empty() {
                    return Ok(None);
                }
            } else if !error_code.is_null() {
                return Err(VerificationError::CloudTrailMalformed(
                    "invalid CloudTrailEvent errorCode",
                ));
            }
        }
    }
    if !detail
        .get("eventSource")
        .and_then(Value::as_str)
        .is_some_and(|source| source.eq_ignore_ascii_case(rule.source))
        || detail.get("eventName").and_then(Value::as_str) != Some(event_name)
    {
        return Err(VerificationError::CloudTrailMalformed(
            "CloudTrailEvent identity",
        ));
    }
    let caller_arn = detail
        .get("userIdentity")
        .and_then(|identity| identity.get("arn"))
        .and_then(Value::as_str)
        .filter(|arn| !arn.is_empty())
        .ok_or(VerificationError::CloudTrailMalformed("missing caller ARN"))?;
    let region = if rule.behavior == EventBehavior::RegionOptInHistory {
        parameter_value(
            detail.get("requestParameters"),
            &["regionName", "RegionName"],
        )
        .filter(|region| super::valid_region(region))
        .ok_or(VerificationError::CloudTrailMalformed(
            "missing region opt-in target region",
        ))?
    } else {
        detail
            .get("awsRegion")
            .and_then(Value::as_str)
            .filter(|region| !region.is_empty())
            .unwrap_or(query_region)
    };
    let disposition = event_disposition(rule.behavior, detail.get("requestParameters"));
    if disposition == EventDisposition::Ignore {
        return Ok(None);
    }
    Ok(Some(ParsedEvent {
        record: BedrockHistoryEvent {
            check: rule.check,
            timestamp,
            region: region.to_owned(),
            event_name: event_name.to_owned(),
            caller_arn: caller_arn.to_owned(),
        },
        disposition,
    }))
}

fn embedded_event_source_matches(
    event_source: Option<&Value>,
    expected: &str,
) -> Result<bool, VerificationError> {
    let event_source =
        event_source
            .and_then(Value::as_str)
            .ok_or(VerificationError::CloudTrailMalformed(
                "CloudTrailEvent identity",
            ))?;
    Ok(event_source.eq_ignore_ascii_case(expected))
}

fn rules_for_scope(scope: EventScope) -> impl Iterator<Item = EventRule> + 'static {
    EVENT_RULES
        .iter()
        .copied()
        .filter(move |rule| rule.scope == scope)
}

#[cfg(test)]
pub(super) fn event_source_for_name(event_name: &str) -> Option<&'static str> {
    event_rule_by_name(event_name).map(|rule| rule.source)
}

#[cfg(test)]
fn event_rule_by_name(event_name: &str) -> Option<EventRule> {
    EVENT_RULES
        .iter()
        .copied()
        .find(|rule| rule.name == event_name)
}

fn event_disposition(behavior: EventBehavior, params: Option<&Value>) -> EventDisposition {
    match behavior {
        EventBehavior::Finding | EventBehavior::RegionOptInHistory => EventDisposition::Finding,
        EventBehavior::Informational => EventDisposition::Informational,
        EventBehavior::LoggingConfiguration => logging_configuration_disposition(params),
        EventBehavior::AccountRetention => {
            if parameter_value(params, &["mode"]) == Some("none") {
                EventDisposition::Informational
            } else {
                EventDisposition::Finding
            }
        }
        EventBehavior::TrustedAccessEnrollment => {
            if parameter_value(params, &["optIn", "optInStatus", "status"])
                .is_some_and(|value| value.eq_ignore_ascii_case("disabled"))
            {
                EventDisposition::Informational
            } else {
                EventDisposition::Finding
            }
        }
        EventBehavior::DefaultProject => project_disposition(params),
    }
}

fn logging_configuration_disposition(params: Option<&Value>) -> EventDisposition {
    let Some(params) = params.and_then(Value::as_object) else {
        return EventDisposition::Finding;
    };
    let Some(config) = params.get("loggingConfig").and_then(Value::as_object) else {
        return EventDisposition::Finding;
    };
    for (key, value) in config {
        match key.as_str() {
            "s3Config" | "cloudWatchConfig" if !value.is_null() => {
                return EventDisposition::Finding;
            }
            "s3Config" | "cloudWatchConfig" => {}
            "textDataDeliveryEnabled"
            | "imageDataDeliveryEnabled"
            | "audioDataDeliveryEnabled"
            | "embeddingDataDeliveryEnabled"
            | "videoDataDeliveryEnabled"
                if value.is_boolean() => {}
            _ => return EventDisposition::Finding,
        }
    }
    EventDisposition::Informational
}

fn project_disposition(params: Option<&Value>) -> EventDisposition {
    let Some(params) = params.and_then(Value::as_object) else {
        return EventDisposition::Finding;
    };
    let Some(identifier) = params
        .get("projectIdentifier")
        .and_then(Value::as_str)
        .filter(|identifier| !identifier.is_empty())
    else {
        return EventDisposition::Finding;
    };
    let project_id = identifier.rsplit('/').next().unwrap_or(identifier);
    if project_id != "default" {
        return EventDisposition::Ignore;
    }
    let Some(retention) = params.get("dataRetention").and_then(Value::as_object) else {
        return EventDisposition::Finding;
    };
    if retention
        .get("mode")
        .and_then(Value::as_str)
        .filter(|mode| !mode.is_empty())
        .is_some_and(|mode| matches!(mode, "none" | "inherit"))
    {
        EventDisposition::Informational
    } else {
        EventDisposition::Finding
    }
}

fn is_opt_in_required(error: &VerificationError) -> bool {
    matches!(
        error,
        VerificationError::HttpStatus {
            code: Some(code),
            ..
        } if code == "OptInRequiredException"
    )
}

fn region_not_covered_message(region: &str) -> String {
    format!(
        "CloudTrail Bedrock history in {region} is incomplete; review region status and CloudTrail access."
    )
}

fn sorted_regions(regions: HashSet<String>) -> Vec<String> {
    let mut regions = regions.into_iter().collect::<Vec<_>>();
    regions.sort();
    regions
}

fn region_coverage_read_error(regions: &[String], poll: bool) -> BedrockHistoryReadError {
    let kind = if poll {
        VerificationFailureKind::Transient
    } else {
        VerificationFailureKind::Definitive
    };
    BedrockHistoryReadError {
        message: format!(
            "CloudTrail history coverage could not be confirmed for AWS region(s) {}",
            regions.join(", ")
        ),
        fix: format!(
            "Review AWS Region status and allow account:ListRegions and cloudtrail:LookupEvents in {ACCOUNT_MANAGEMENT_REGION}."
        ),
        kind,
    }
}

fn history_budget_read_error() -> BedrockHistoryReadError {
    BedrockHistoryReadError {
        message: "the overall CloudTrail history request or deadline budget was exceeded"
            .to_owned(),
        fix: "Retry the history check; it stopped at its configured request or time limit."
            .to_owned(),
        kind: VerificationFailureKind::Transient,
    }
}

fn region_list_read_error(error: VerificationError) -> BedrockHistoryReadError {
    let kind = classify(&error);
    let code = match &error {
        VerificationError::HttpStatus { code, .. } => code.as_deref(),
        _ => None,
    };
    let denied = matches!(
        code,
        Some("AccessDeniedException" | "UnauthorizedOperation" | "UnrecognizedClientException")
    ) || matches!(
        &error,
        VerificationError::HttpStatus {
            status: StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN,
            ..
        }
    );
    if denied {
        return BedrockHistoryReadError {
            message: format!(
                "AWS denied Account Management ListRegions ({})",
                code.unwrap_or("AccessDenied")
            ),
            fix: "Grant account:ListRegions to the verification IAM user.".to_owned(),
            kind: VerificationFailureKind::Definitive,
        };
    }
    let message = match error {
        VerificationError::AccountRegionListMalformed => {
            "AWS Account Management ListRegions returned a malformed response".to_owned()
        }
        error => format!("AWS Account Management ListRegions could not complete: {error}"),
    };
    let fix = if kind == VerificationFailureKind::Transient {
        "Retry AWS Account Management ListRegions when AWS is available.".to_owned()
    } else {
        "Check the AWS Account Management ListRegions response and grant account:ListRegions to the verification IAM user.".to_owned()
    };
    BedrockHistoryReadError { message, fix, kind }
}

fn parameter_value<'a>(params: Option<&'a Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| params.and_then(|params| params.get(*key)))
        .and_then(Value::as_str)
}

fn append_read(audit: &mut BedrockHistoryAudit, read: HistoryRead) {
    for event in read.events {
        match event.disposition {
            EventDisposition::Finding => audit.findings.push(event.record),
            EventDisposition::Informational => audit.informational.push(event.record),
            EventDisposition::Ignore => {}
        }
    }
    if let Some(error) = read.failure {
        audit.read_errors.push(error);
    }
}

fn clone_read(read: &HistoryRead) -> HistoryRead {
    HistoryRead {
        events: read
            .events
            .iter()
            .map(|event| ParsedEvent {
                record: event.record.clone(),
                disposition: event.disposition,
            })
            .collect(),
        failure: read.failure.clone(),
        not_covered_region: read.not_covered_region.clone(),
    }
}

fn history_read_error(error: VerificationError, lookup_region: &str) -> BedrockHistoryReadError {
    let kind = classify(&error);
    let code = match &error {
        VerificationError::HttpStatus { code, .. } => code.as_deref(),
        _ => None,
    };
    let denied = matches!(
        code,
        Some("AccessDeniedException" | "UnrecognizedClientException")
    ) || matches!(
        &error,
        VerificationError::HttpStatus {
            status: StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN,
            ..
        }
    );
    if denied {
        let code = code.unwrap_or("AccessDenied");
        return BedrockHistoryReadError {
            message: format!("AWS denied CloudTrail LookupEvents ({code})"),
            fix: format!(
                "Grant cloudtrail:LookupEvents to the verification IAM user for {lookup_region}."
            ),
            kind: VerificationFailureKind::Definitive,
        };
    }
    let message = match error {
        VerificationError::CloudTrailMalformed(_) => {
            "CloudTrail LookupEvents returned a malformed response".to_owned()
        }
        error => format!("CloudTrail LookupEvents could not complete: {error}"),
    };
    let fix = if kind == VerificationFailureKind::Transient {
        "Retry the CloudTrail history check when AWS is available.".to_owned()
    } else {
        format!(
            "Check the CloudTrail LookupEvents response and grant cloudtrail:LookupEvents to the verification IAM user for {lookup_region}."
        )
    };
    BedrockHistoryReadError { message, fix, kind }
}

fn is_throttling(error: &VerificationError) -> bool {
    matches!(
        error,
        VerificationError::HttpStatus { code, .. }
            if code.as_deref() == Some("ThrottlingException")
                || code.as_deref() == Some("TooManyRequestsException")
    )
}

fn format_finding(event: &BedrockHistoryEvent) -> String {
    format!(
        "{} {} at {} in {} by {}",
        event.check, event.event_name, event.timestamp, event.region, event.caller_arn
    )
}

fn format_read_error(error: &BedrockHistoryReadError) -> String {
    format!("{}; fix: {}", error.message, error.fix)
}
