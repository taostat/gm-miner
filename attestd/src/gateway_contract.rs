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

/// The drain phrase an adapter adds to its own error body for an upstream
/// account status, so the gateway reroutes instead of failing the buyer.
pub(crate) fn account_marker(status: axum::http::StatusCode) -> Option<&'static str> {
    use axum::http::StatusCode;
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Some("invalid_api_key"),
        StatusCode::PAYMENT_REQUIRED => Some("insufficient_quota"),
        _ => None,
    }
}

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

/// How `classify_upstream` in the gm repo's `gateway/src/pipeline/retry.rs`
/// treats a status whose body is no drain: whether the request is rerouted, and
/// whether the cooldown covers only this miner's route for the model.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GatewayStatusVerdict {
    /// 400, 413 and 422: the buyer's request is wrong; returned as is.
    BuyerError,
    /// 404: this miner's provider lacks the model; rerouted.
    RerouteModel,
    /// 5xx: a short per-model cooldown; rerouted.
    RerouteServerError,
    /// Other statuses: the miner's provider is rejected; rerouted.
    RerouteProvider,
}

#[cfg(test)]
pub(crate) fn gateway_status_verdict(status: axum::http::StatusCode) -> GatewayStatusVerdict {
    match status.as_u16() {
        500..=599 => GatewayStatusVerdict::RerouteServerError,
        400 | 413 | 422 => GatewayStatusVerdict::BuyerError,
        404 => GatewayStatusVerdict::RerouteModel,
        _ => GatewayStatusVerdict::RerouteProvider,
    }
}
