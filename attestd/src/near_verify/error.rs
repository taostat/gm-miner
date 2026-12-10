use axum::body::Body;
use axum::http::{header, HeaderValue, Response, StatusCode};
use tracing::warn;

/// Why a NEAR request did not complete. Every variant fails closed: nothing
/// is sent to NEAR unencrypted and no unauthenticated byte reaches the caller.
#[derive(Debug, thiserror::Error)]
pub enum NearError {
    /// The caller's request is not one this proxy serves.
    #[error("{0}")]
    BadRequest(String),
    /// Envoy did not inject a NEAR credential.
    #[error("the request carries no NEAR bearer credential")]
    MissingCredential,
    /// NEAR answered a non-success status; only the status is passed through.
    #[error("NEAR answered {status}")]
    Upstream { status: StatusCode },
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
            Self::MissingCredential => StatusCode::UNAUTHORIZED,
            Self::Upstream { status } => *status,
            Self::Attestation(_) | Self::Transport(_) | Self::BadResponse(_) => {
                StatusCode::BAD_GATEWAY
            }
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "gm_near_bad_request",
            Self::MissingCredential => "gm_near_missing_credential",
            Self::Upstream { .. } => "gm_near_upstream_status",
            Self::Attestation(_) => "gm_near_attestation_failed",
            Self::Transport(_) => "gm_near_transport_failed",
            Self::BadResponse(_) => "gm_near_response_rejected",
        }
    }

    // NEAR's own error bodies are outside the encrypted envelope, so the body
    // stays gm-authored; the gm gateway reads these `error.code`s as a worker
    // account failure and reroutes instead of returning the status to the buyer.
    fn account_code(&self) -> Option<&'static str> {
        match self {
            Self::MissingCredential => Some("invalid_api_key"),
            Self::Upstream { status } => match *status {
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
        if let Some(code) = self.account_code() {
            error["code"] = serde_json::Value::from(code);
        }
        let body = serde_json::json!({ "error": error });
        let mut response = Response::new(Body::from(body.to_string()));
        *response.status_mut() = status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response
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
            let (passed, text) = body_text(NearError::Upstream { status }).await;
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
            let (passed, text) = body_text(NearError::Upstream { status }).await;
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
}
