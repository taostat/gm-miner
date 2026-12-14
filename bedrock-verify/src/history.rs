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
    BedrockCredentials, BedrockVerifier, Gate, OnIncomplete, VerificationFailureKind,
};

const BEDROCK_EVENT_SOURCE: &str = "bedrock.amazonaws.com";
const ORGANIZATIONS_EVENT_SOURCE: &str = "organizations.amazonaws.com";
const ORGANIZATIONS_REGION: &str = "us-east-1";
const MAX_RESULTS: u8 = 50;
pub(super) const MAX_PAGES: usize = 20;
const CLOUDTRAIL_EVENT_HISTORY_RETENTION: Duration = Duration::from_hours(2_160);
const DOCTOR_SAFETY_MARGIN: Duration = Duration::from_hours(24);
const DOCTOR_LOOKBACK: Duration = Duration::from_secs(
    CLOUDTRAIL_EVENT_HISTORY_RETENTION.as_secs() - DOCTOR_SAFETY_MARGIN.as_secs(),
);
const VERIFY_OVERLAP: Duration = Duration::from_mins(15);
const MIN_REQUEST_INTERVAL: Duration = Duration::from_millis(500);
const THROTTLE_BACKOFF: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];
const HISTORY_DEADLINE: Duration = Duration::from_secs(30);
const HISTORY_REQUEST_BUDGET: usize = 256;
const CLOUDTRAIL_TARGET: &str =
    "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents";
const DEFAULT_RETENTION_MODES: &[&str] = &["none"];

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

/// Results from one `verify_since` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockHistoryPoll {
    pub lookup_count: usize,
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
    Organizations,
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
    DefaultProject,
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
}

#[derive(Default)]
struct RequestPacer<'a> {
    last_request: Option<Instant>,
    /// Told when a lookup is throttled, before the retry waits: a throttled
    /// call is one that did not complete, even when its retry does.
    on_throttle: Option<&'a OnIncomplete<'a>>,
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
    /// Audit `CloudTrail` history for the supplied Bedrock regions.
    ///
    /// Regional changes are read from the supplied regions. Organizations
    /// events are returned as informational history.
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
        let regional_rules = rules_for_scope(EventScope::Regional)
            .filter(|rule| rule.behavior != EventBehavior::Informational)
            .collect::<Vec<_>>();
        for audit_index in 0..report.audits.len() {
            let region = report.audits[audit_index].region.clone();
            for rule in &regional_rules {
                if budget.was_exceeded() {
                    break;
                }
                let pacer = pacers.entry(region.clone()).or_default();
                let read = self
                    .read_events(
                        credentials,
                        &region,
                        *rule,
                        range,
                        pacer,
                        &budget,
                        false,
                        &mut report.lookup_count,
                        DEFAULT_RETENTION_MODES,
                    )
                    .await;
                append_read(&mut report.audits[audit_index], read);
                if budget.was_exceeded() {
                    break;
                }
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
                            false,
                            &mut lookup_count,
                            DEFAULT_RETENTION_MODES,
                        )
                        .await;
                    report.lookup_count += lookup_count;
                    let failure = read.failure.take();
                    append_read(&mut report.audits[audit_index], read);
                    if let Some(error) = failure {
                        report.informational.push(format!(
                            "{} regional history in {region} is informational and could not be read: {}",
                            rule.name,
                            format_read_error(&error)
                        ));
                    }
                }
            }
            let organization_rules = rules_for_scope(EventScope::Organizations).collect::<Vec<_>>();
            let organization_pacer = pacers.entry(ORGANIZATIONS_REGION.to_owned()).or_default();
            for rule in organization_rules {
                if informational_budget.was_exceeded() {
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
                        false,
                        &mut lookup_count,
                        DEFAULT_RETENTION_MODES,
                    )
                    .await;
                report.lookup_count += lookup_count;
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

    /// Verify regional Bedrock history associated with an anchor.
    ///
    /// C7 Organizations history is not part of this gate. The current effective
    /// policy check remains the gate for C7.
    ///
    /// # Errors
    /// Returns a definitive error for a finding, future anchor, or malformed
    /// response, and a transient error when `CloudTrail` could not complete a read.
    ///
    /// `on_incomplete` reports each throttled retry and the first incomplete
    /// lookup while the remaining lookups still run.
    pub async fn verify_since(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        anchor: SystemTime,
        on_incomplete: &OnIncomplete<'_>,
    ) -> anyhow::Result<BedrockHistoryPoll> {
        self.verify_since_with_retention_modes(
            credentials,
            region,
            anchor,
            DEFAULT_RETENTION_MODES,
            on_incomplete,
        )
        .await
    }

    /// Verify regional Bedrock history using the retention modes shared by its Runtime bindings.
    ///
    /// # Errors
    /// Returns an error for a finding, invalid region, future anchor, or incomplete history read.
    pub async fn verify_since_with_retention_modes(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        anchor: SystemTime,
        allowed_retention_modes: &[&str],
        on_incomplete: &OnIncomplete<'_>,
    ) -> anyhow::Result<BedrockHistoryPoll> {
        if !super::valid_region(region) {
            return Err(VerificationError::InvalidRegion.into());
        }
        self.verify_since_at_with_retention_modes(
            credentials,
            region,
            anchor,
            SystemTime::now(),
            allowed_retention_modes,
            on_incomplete,
        )
        .await
    }

    pub(super) async fn verify_since_at_with_retention_modes(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        anchor: SystemTime,
        now: SystemTime,
        allowed_retention_modes: &[&str],
        on_incomplete: &OnIncomplete<'_>,
    ) -> anyhow::Result<BedrockHistoryPoll> {
        self.verify_since_at_with_limits_and_modes(
            credentials,
            region,
            anchor,
            now,
            HISTORY_BUDGET,
            allowed_retention_modes,
            on_incomplete,
        )
        .await
    }

    #[cfg(test)]
    pub(super) async fn verify_since_at(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        anchor: SystemTime,
        now: SystemTime,
    ) -> anyhow::Result<BedrockHistoryPoll> {
        self.verify_since_at_with_limits(credentials, region, anchor, now, HISTORY_BUDGET, &|| {})
            .await
    }

    #[cfg(test)]
    pub(super) async fn verify_since_at_with_limits(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        anchor: SystemTime,
        now: SystemTime,
        limits: HistoryBudgetLimits,
        on_incomplete: &OnIncomplete<'_>,
    ) -> anyhow::Result<BedrockHistoryPoll> {
        self.verify_since_at_with_limits_and_modes(
            credentials,
            region,
            anchor,
            now,
            limits,
            DEFAULT_RETENTION_MODES,
            on_incomplete,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the bounded poll carries its clock, request budget, retention policy, and callback"
    )]
    async fn verify_since_at_with_limits_and_modes(
        &self,
        credentials: &BedrockCredentials,
        region: &str,
        anchor: SystemTime,
        now: SystemTime,
        limits: HistoryBudgetLimits,
        allowed_retention_modes: &[&str],
        on_incomplete: &OnIncomplete<'_>,
    ) -> anyhow::Result<BedrockHistoryPoll> {
        let gate = Gate::new(false, on_incomplete);
        let range = verify_range(anchor, now)?;
        let mut audit = BedrockHistoryAudit::new(region);
        let mut poll = BedrockHistoryPoll { lookup_count: 0 };
        let budget = Arc::new(HistoryBudget::new(limits));
        let mut pacer = RequestPacer {
            last_request: None,
            on_throttle: Some(on_incomplete),
        };
        let regional_rules = rules_for_scope(EventScope::Regional)
            .filter(|rule| rule.behavior != EventBehavior::Informational)
            .collect::<Vec<_>>();
        for rule in regional_rules {
            if budget.was_exceeded() {
                break;
            }
            let read = self
                .read_events(
                    credentials,
                    region,
                    rule,
                    range,
                    &mut pacer,
                    &budget,
                    true,
                    &mut poll.lookup_count,
                    allowed_retention_modes,
                )
                .await;
            append_read(&mut audit, read);
            if audit
                .read_errors
                .iter()
                .any(|error| error.kind == VerificationFailureKind::Transient)
            {
                gate.report();
            }
            if !audit.findings.is_empty()
                || audit
                    .read_errors
                    .iter()
                    .any(|error| error.kind == VerificationFailureKind::Definitive)
            {
                break;
            }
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
        pacer: &mut RequestPacer<'_>,
        budget: &HistoryBudget,
        fail_fast: bool,
        lookup_count: &mut usize,
        allowed_retention_modes: &[&str],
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
                    result.failure = Some(history_read_error(error, region));
                    return result;
                }
            };
            let page =
                match parse_lookup_page(&response.body, rule, region, allowed_retention_modes) {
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
            let page_has_finding = events
                .iter()
                .any(|event| matches!(&event.disposition, EventDisposition::Finding));
            result.events.extend(events);
            if let Some(error) = failure {
                result.failure = Some(history_read_error(error, region));
            }
            if fail_fast && page_has_finding {
                return result;
            }
            if result.failure.is_some() {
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
        pacer: &mut RequestPacer<'_>,
        budget: &HistoryBudget,
        lookup_count: &mut usize,
    ) -> Result<super::Response, VerificationError> {
        let mut retries = 0;
        loop {
            pacer.wait(budget).await?;
            *lookup_count = lookup_count.saturating_add(1);
            let pending_response = budget
                .run(self.request_headers(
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
            let response = if pending_response.is_definitive_denial() {
                self.read_response(pending_response).await?
            } else {
                budget.run(self.read_response(pending_response)).await??
            };
            if !response.failed(false) {
                return Ok(response);
            }
            let error = super::http_error(
                response.status,
                &response.body,
                false,
                response.error_type.as_deref(),
            );
            // A denial anywhere in the response outranks a throttling code.
            if super::classify(&error) == VerificationFailureKind::Definitive
                || !is_throttling(&error)
                || retries >= THROTTLE_BACKOFF.len()
            {
                return Err(error);
            }
            if let Some(report) = pacer.on_throttle {
                // Even a successful poll can have several throttles. A fast
                // check between them cannot count towards recovery.
                report();
            }
            budget.run(sleep(THROTTLE_BACKOFF[retries])).await?;
            retries += 1;
        }
    }
}

impl RequestPacer<'_> {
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

fn parse_lookup_page(
    body: &[u8],
    rule: EventRule,
    query_region: &str,
    allowed_retention_modes: &[&str],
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
        match parse_cloudtrail_event(event, rule, query_region, allowed_retention_modes) {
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
    allowed_retention_modes: &[&str],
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
    let region = detail
        .get("awsRegion")
        .and_then(Value::as_str)
        .filter(|region| !region.is_empty())
        .unwrap_or(query_region);
    let disposition = event_disposition(
        rule.behavior,
        detail.get("requestParameters"),
        allowed_retention_modes,
    );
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

fn event_disposition(
    behavior: EventBehavior,
    params: Option<&Value>,
    allowed_retention_modes: &[&str],
) -> EventDisposition {
    match behavior {
        EventBehavior::Finding => EventDisposition::Finding,
        EventBehavior::Informational => EventDisposition::Informational,
        EventBehavior::LoggingConfiguration => logging_configuration_disposition(params),
        EventBehavior::AccountRetention => {
            if parameter_value(params, &["mode"])
                .is_some_and(|mode| allowed_retention_modes.contains(&mode))
            {
                EventDisposition::Informational
            } else {
                EventDisposition::Finding
            }
        }
        EventBehavior::DefaultProject => project_disposition(params, allowed_retention_modes),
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

fn project_disposition(
    params: Option<&Value>,
    allowed_retention_modes: &[&str],
) -> EventDisposition {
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
    match retention.get("mode").and_then(Value::as_str) {
        Some("inherit") => EventDisposition::Informational,
        Some(mode) if allowed_retention_modes.contains(&mode) => EventDisposition::Informational,
        _ => EventDisposition::Finding,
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
