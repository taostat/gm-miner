use axum::body::Body;
use axum::http::{header, HeaderValue, Response, StatusCode};
use tracing::warn;

use crate::gateway_contract::signals_context_window;

/// Why a NEAR request did not complete. Every variant fails closed: nothing
/// is sent to NEAR unencrypted and no unauthenticated byte reaches the caller.
#[derive(Debug, thiserror::Error)]
pub enum NearError {
    /// The caller's request is not one this proxy serves.
    #[error("{0}")]
    BadRequest(String),
    /// The sealed request would exceed the gateway's body limit.
    #[error("the sealed NEAR request would be {size} bytes; the gateway accepts at most {max}", max = crate::near_verify::e2ee::MAX_OUTER_BYTES)]
    PayloadTooLarge { size: usize },
    /// Envoy did not inject a NEAR credential.
    #[error("the request carries no NEAR bearer credential")]
    MissingCredential,
    /// NEAR answered a status other than 200; only an error status and a
    /// bounded `Retry-After` are passed through.
    #[error("NEAR answered {status}")]
    Upstream {
        status: StatusCode,
        retry_after: Option<u32>,
    },
    /// NEAR refused the request as longer than the model's context window.
    #[error("the request exceeds the NEAR model's context window")]
    ContextWindowExceeded { status: StatusCode },
    /// NEAR no longer serves the pinned model key. The key is dropped and the
    /// next request verifies a fresh one; this one is not replayed.
    #[error("NEAR no longer serves the verified model key; retry")]
    StaleModelKey,
    /// NEAR's credit left on the account cannot hold this request; a smaller
    /// one may still pass, so it is no account failure.
    #[error("the NEAR account's remaining credit cannot cover this request")]
    RequestOverCredit,
    /// The shared budget for buffered responses is in use; retry.
    #[error("the NEAR verifier is buffering its maximum response volume; retry")]
    Busy,
    /// The gateway or model evidence could not be obtained or failed a check.
    #[error("attestation failed: {0:#}")]
    Attestation(anyhow::Error),
    /// The request could not be sent or its response did not arrive.
    #[error("transport failed: {0:#}")]
    Transport(anyhow::Error),
    /// The response was not an authenticated E2EE v4 answer to this request.
    #[error("response rejected: {0:#}")]
    BadResponse(anyhow::Error),
}

impl NearError {
    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::StaleModelKey | Self::Busy | Self::RequestOverCredit => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::MissingCredential => StatusCode::UNAUTHORIZED,
            Self::ContextWindowExceeded { status } => *status,
            Self::Upstream { status, .. }
                if status.is_client_error() || status.is_server_error() =>
            {
                *status
            }
            Self::Upstream { .. }
            | Self::Attestation(_)
            | Self::Transport(_)
            | Self::BadResponse(_) => StatusCode::BAD_GATEWAY,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "gm_near_bad_request",
            Self::PayloadTooLarge { .. } => "gm_near_payload_too_large",
            Self::StaleModelKey => "gm_near_stale_model_key",
            Self::Busy => "gm_near_busy",
            Self::RequestOverCredit => "gm_near_request_over_credit",
            Self::MissingCredential => "gm_near_missing_credential",
            Self::Upstream { .. } => "gm_near_upstream_status",
            Self::ContextWindowExceeded { .. } => "gm_near_context_window_exceeded",
            Self::Attestation(_) => "gm_near_attestation_failed",
            Self::Transport(_) => "gm_near_transport_failed",
            Self::BadResponse(_) => "gm_near_response_rejected",
        }
    }

    // NEAR's own error bodies are outside the encrypted envelope, so the body
    // stays gm-authored; the gm gateway reroutes on these `error.code`s instead
    // of returning the status to the buyer.
    fn code(&self) -> Option<&'static str> {
        match self {
            Self::MissingCredential => Some("invalid_api_key"),
            Self::ContextWindowExceeded { .. } => Some("context_length_exceeded"),
            Self::Upstream { status, .. } => match *status {
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Some("invalid_api_key"),
                StatusCode::PAYMENT_REQUIRED => Some("insufficient_quota"),
                _ => None,
            },
            _ => None,
        }
    }

    /// The JSON error response carrying the status and the cause.
    #[must_use]
    pub fn into_response(self) -> Response<Body> {
        let status = self.status();
        let message = self.to_string();
        warn!(%status, kind = self.kind(), cause = %message, "NEAR request failed closed");
        let mut error = serde_json::json!({"type": self.kind(), "message": message});
        if let Some(code) = self.code() {
            error["code"] = serde_json::Value::from(code);
        }
        let body = serde_json::json!({ "error": error });
        let mut response = Response::new(Body::from(body.to_string()));
        *response.status_mut() = status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let (
            StatusCode::TOO_MANY_REQUESTS,
            Self::Upstream {
                retry_after: Some(seconds),
                ..
            },
        ) = (status, &self)
        {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(*seconds));
        }
        response
    }
}

/// The refusals in NEAR's error body that the gm gateway must tell apart:
/// a request too long for the model, whose own limit carries `error.code` and
/// an engine's only the engine's message, and a request whose hold exceeds the
/// account's remaining credit, which a smaller request could still pass.
pub(super) fn read_refusal(status: StatusCode, body: &[u8]) -> Option<NearError> {
    #[derive(serde::Deserialize)]
    struct Body {
        error: Detail,
    }
    #[derive(serde::Deserialize)]
    struct Detail {
        code: Option<serde_json::Value>,
        #[serde(rename = "type")]
        kind: Option<serde_json::Value>,
        message: Option<String>,
    }
    let Body { error } = serde_json::from_slice::<Body>(body).ok()?;
    let text = |field: &Option<serde_json::Value>| field.as_ref()?.as_str().map(str::to_owned);
    match status {
        StatusCode::PAYMENT_REQUIRED
            if text(&error.kind).as_deref() == Some("insufficient_credits") =>
        {
            Some(NearError::RequestOverCredit)
        }
        StatusCode::BAD_REQUEST
        | StatusCode::PAYLOAD_TOO_LARGE
        | StatusCode::UNPROCESSABLE_ENTITY
            if text(&error.code).as_deref() == Some("context_length_exceeded")
                || error.message.as_deref().is_some_and(signals_context_window) =>
        {
            Some(NearError::ContextWindowExceeded { status })
        }
        _ => None,
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test bodies are local JSON")]
mod tests {
    use super::*;
    use crate::gateway_contract::{gateway_reads_drain, signals_drain};
    use http_body_util::BodyExt as _;

    async fn body_text(error: NearError) -> (StatusCode, String) {
        let response = error.into_response();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn account_statuses_read_as_a_worker_account_failure() {
        for status in [
            StatusCode::UNAUTHORIZED,
            StatusCode::PAYMENT_REQUIRED,
            StatusCode::FORBIDDEN,
        ] {
            let (passed, text) = body_text(NearError::Upstream {
                status,
                retry_after: None,
            })
            .await;
            assert_eq!(passed, status);
            assert!(gateway_reads_drain(status, &text), "{text}");
        }
        let (status, text) = body_text(NearError::MissingCredential).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(gateway_reads_drain(status, &text), "{text}");
    }

    #[tokio::test]
    async fn other_failures_never_read_as_an_account_failure() {
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::CONFLICT,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let (passed, text) = body_text(NearError::Upstream {
                status,
                retry_after: None,
            })
            .await;
            assert_eq!(passed, status);
            assert!(!signals_drain(&text), "{text}");
        }
        for error in [
            NearError::Attestation(anyhow::anyhow!("replica OS image is not reviewed")),
            NearError::Transport(anyhow::anyhow!("NEAR inference timed out")),
            NearError::BadResponse(anyhow::anyhow!("response frame does not authenticate")),
        ] {
            let (status, text) = body_text(error).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY);
            assert!(!signals_drain(&text), "{text}");
        }
    }

    #[tokio::test]
    async fn an_unexpected_success_or_redirect_becomes_a_bad_gateway() {
        for status in [
            StatusCode::CREATED,
            StatusCode::NO_CONTENT,
            StatusCode::FOUND,
            StatusCode::NOT_MODIFIED,
        ] {
            let (passed, text) = body_text(NearError::Upstream {
                status,
                retry_after: None,
            })
            .await;
            assert_eq!(passed, StatusCode::BAD_GATEWAY, "{status}");
            assert!(!signals_drain(&text), "{text}");
        }
    }

    #[tokio::test]
    async fn a_rate_limit_keeps_its_retry_hint_but_not_the_provider_body() {
        let response = NearError::Upstream {
            status: StatusCode::TOO_MANY_REQUESTS,
            retry_after: Some(30),
        }
        .into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "30");
        let unavailable = NearError::Upstream {
            status: StatusCode::SERVICE_UNAVAILABLE,
            retry_after: Some(30),
        }
        .into_response();
        assert!(unavailable.headers().get(header::RETRY_AFTER).is_none());
    }

    fn context_window_refused(status: StatusCode, body: &[u8]) -> bool {
        matches!(
            read_refusal(status, body),
            Some(NearError::ContextWindowExceeded { .. })
        )
    }

    #[test]
    fn only_a_request_status_reads_as_a_context_window_refusal() {
        let near = br#"{"error":{"message":"x","code":"context_length_exceeded"}}"#;
        let engine = br#"{"error":{"message":"is longer than the maximum model length"}}"#;
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::PAYLOAD_TOO_LARGE,
            StatusCode::UNPROCESSABLE_ENTITY,
        ] {
            assert!(context_window_refused(status, near));
            assert!(context_window_refused(status, engine));
        }
        assert!(!context_window_refused(
            StatusCode::SERVICE_UNAVAILABLE,
            near
        ));
        assert!(!context_window_refused(
            StatusCode::BAD_REQUEST,
            b"maximum context length"
        ));
        assert!(!context_window_refused(
            StatusCode::BAD_REQUEST,
            br#"{"error":{"message":"request entity too large","code":"too_large"}}"#
        ));
    }

    // cloud-api authorize.rs (d6f1e32) `refusal`: the 402 bodies it sends.
    fn near_402(kind: &str) -> String {
        format!(r#"{{"error":{{"message":"m","type":"{kind}","param":null,"code":null}}}}"#)
    }

    async fn answered_402(kind: &str) -> (StatusCode, String) {
        let body = near_402(kind);
        let error = read_refusal(StatusCode::PAYMENT_REQUIRED, body.as_bytes()).unwrap_or(
            NearError::Upstream {
                status: StatusCode::PAYMENT_REQUIRED,
                retry_after: None,
            },
        );
        body_text(error).await
    }

    #[tokio::test]
    async fn an_exhausted_account_drains_but_one_unaffordable_request_does_not() {
        for kind in [
            "no_credits",
            "api_key_limit_exceeded",
            "no_limit_configured",
        ] {
            let (status, text) = answered_402(kind).await;
            assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{kind}");
            assert!(gateway_reads_drain(status, &text), "{kind}: {text}");
        }
        let (status, text) = answered_402("insufficient_credits").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!gateway_reads_drain(status, &text), "{text}");
        assert!(!signals_drain(&text), "{text}");
        assert!(text.contains("gm_near_request_over_credit"), "{text}");
    }
}
