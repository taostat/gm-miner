//! Mirror of the gm gateway's error-body classifiers, so adapter-written
//! bodies never read as a provider-account failure or a context-window
//! refusal by accident.

/// Phrases of `is_provider_account_drain` in the gm repo's
/// `gateway/src/pipeline/retry.rs`, matched here on any status and anywhere in
/// the body; the gateway's own check is narrower, so this one errs strict.
pub(crate) const DRAIN_SIGNALS: &[&str] = &[
    "insufficient_quota",
    "exceeded your current quota",
    "add credits to your account",
    "billing_hard_limit_reached",
    "billing hard limit",
    "credit balance is too low",
    "reached your specified api usage limits",
    "account is not active",
    "account has been deactivated",
    "invalid_api_key",
    "incorrect api key",
    "pay with fiat or send tao",
    "exceeded_current_quota_error",
];

pub(crate) fn signals_drain(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    DRAIN_SIGNALS.iter().any(|signal| lower.contains(signal))
}

/// `DRAIN_IDENTIFIERS` of `is_provider_account_drain`: the exact `error.code`
/// or `error.type` the gateway reads as an account drain of a JSON body, and
/// only at these statuses.
#[cfg(test)]
const DRAIN_IDENTIFIERS: &[(&str, &[u16])] = &[
    ("insufficient_quota", &[402, 429]),
    ("billing_hard_limit_reached", &[429]),
    ("credit_balance_exhausted", &[429]),
    ("organization_spend_limit_exceeded", &[429]),
    ("project_spend_limit_exceeded", &[429]),
    ("organization_usage_limit_exceeded", &[429]),
    ("invalid_api_key", &[401, 403]),
    ("exceeded_current_quota_error", &[429]),
];

/// Whether the gm gateway's structured check reads this JSON error body,
/// answered with `status`, as a provider-account drain.
#[cfg(test)]
pub(crate) fn gateway_reads_drain(status: axum::http::StatusCode, body: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    let error = value.get("error");
    let tokens = [
        error.and_then(|e| e.get("code")),
        error.and_then(|e| e.get("type")),
    ];
    let drains = tokens
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .any(|token| {
            DRAIN_IDENTIFIERS.iter().any(|(identifier, statuses)| {
                *identifier == token && statuses.contains(&status.as_u16())
            })
        });
    drains
}

/// Mirrors `is_context_window_exceeded` in the gm repo's
/// `gateway/src/pipeline/retry.rs`, which reroutes a match to a wider window.
pub(crate) const CONTEXT_WINDOW_SIGNALS: &[&str] = &[
    "context_length_exceeded",
    "maximum context length",
    "prompt is too long",
    "exceed context limit",
    "longer than the maximum model length",
    "exceeds the model's context window",
];

pub(crate) fn signals_context_window(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    CONTEXT_WINDOW_SIGNALS
        .iter()
        .any(|signal| lower.contains(signal))
}
