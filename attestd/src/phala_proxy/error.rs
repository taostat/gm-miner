use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Response, StatusCode};
use tracing::warn;

use crate::gateway_contract::account_marker;

use crate::phala_verify::PhalaError;
use crate::strict_json::parse_unique_json;

/// Upstream error codes passed on to the gm gateway, which acts on them: an
/// exhausted account and an over-long context.
const PASSED_CODES: [&str; 8] = [
    "insufficient_quota",
    "billing_hard_limit_reached",
    "credit_balance_exhausted",
    "organization_spend_limit_exceeded",
    "project_spend_limit_exceeded",
    "organization_usage_limit_exceeded",
    "exceeded_current_quota_error",
    "context_length_exceeded",
];
/// The longest `Retry-After` passed on, in seconds.
const MAX_RETRY_AFTER: u64 = 86_400;

/// What of an upstream error response is passed on. Its message and any
/// other header or field never are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpstreamSignal {
    /// A numeric `Retry-After`, in seconds.
    pub retry_after: Option<u64>,
    /// An `OpenAI` `error.code` or `error.type` from [`PASSED_CODES`].
    pub code: Option<&'static str>,
}

impl UpstreamSignal {
    /// The signal in an upstream error's `headers` and `body`.
    #[must_use]
    pub fn read(headers: &HeaderMap, body: &[u8]) -> Self {
        let retry_after = headers
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
            .filter(|seconds| *seconds <= MAX_RETRY_AFTER);
        let code = parse_unique_json(body).ok().and_then(|value| {
            let error = value.get("error")?;
            ["code", "type"].into_iter().find_map(|field| {
                let named = error.get(field)?.as_str()?;
                PASSED_CODES.into_iter().find(|code| *code == named)
            })
        });
        Self { retry_after, code }
    }
}

/// Why a Redpill request did not complete. Every variant fails closed: no
/// response byte that depends on unverified evidence reaches the caller.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The caller's request is not one this proxy serves.
    #[error("{0}")]
    BadRequest(String),
    /// The selector names a model this worker's verifier does not know, as
    /// when the registry is ahead of it; the gm gateway reroutes on 404.
    #[error("this worker does not serve the selected Redpill model")]
    UnsupportedModel,
    /// Envoy did not inject a Redpill credential.
    #[error("the request carries no Redpill bearer credential")]
    MissingCredential,
    /// The gateway answered a non-success status; it is passed through
    /// with its sanitized signal.
    #[error("Redpill answered {status}")]
    Upstream {
        status: StatusCode,
        signal: UpstreamSignal,
    },
    /// A service the verdict depends on could not be reached or answered
    /// unusably; the same request may verify later.
    #[error("attestation unavailable: {0}")]
    Unavailable(String),
    /// Evidence was obtained and failed verification.
    #[error("attestation rejected: {0}")]
    Rejected(String),
}

impl ProxyError {
    pub(crate) fn upstream(status: StatusCode) -> Self {
        Self::Upstream {
            status,
            signal: UpstreamSignal::default(),
        }
    }

    pub(crate) fn unavailable(detail: impl std::fmt::Display) -> Self {
        Self::Unavailable(detail.to_string())
    }

    pub(crate) fn rejected(detail: impl std::fmt::Display) -> Self {
        Self::Rejected(detail.to_string())
    }

    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::UnsupportedModel => StatusCode::NOT_FOUND,
            Self::MissingCredential => StatusCode::UNAUTHORIZED,
            // 421 is reserved for the miner's own key-slot mismatch.
            Self::Rejected(_)
            | Self::Upstream {
                status: StatusCode::MISDIRECTED_REQUEST,
                ..
            } => StatusCode::BAD_GATEWAY,
            Self::Upstream { status, .. } => *status,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "gm_redpill_bad_request",
            Self::UnsupportedModel => "gm_redpill_unsupported_model",
            Self::MissingCredential => "gm_redpill_missing_credential",
            Self::Upstream { .. } => "gm_redpill_upstream_status",
            Self::Unavailable(_) => "gm_redpill_attestation_unavailable",
            Self::Rejected(_) => "gm_redpill_attestation_rejected",
        }
    }

    /// The gm gateway reads these phrases as a worker account failure and
    /// reroutes; a missing injected key is the worker's misconfiguration.
    /// On 401, 402 and 403 the status's own marker wins over a passed code.
    fn account_marker(&self) -> Option<&'static str> {
        match self {
            Self::MissingCredential => Some("invalid_api_key"),
            Self::Upstream { status, signal } => account_marker(*status).or(signal.code),
            _ => None,
        }
    }

    /// The JSON error response carrying the status and the cause.
    #[must_use]
    pub fn into_response(self) -> Response<Body> {
        let status = self.status();
        warn!(%status, kind = self.kind(), cause = %self, "Redpill request failed closed");
        // Dependency detail stays in the log: the gateway classifies bodies.
        let message = match (&self, self.account_marker()) {
            (_, Some(marker)) => format!("{self} ({marker})"),
            (Self::Unavailable(_), None) => "Redpill attestation unavailable".to_owned(),
            (Self::Rejected(_), None) => "Redpill attestation rejected".to_owned(),
            (_, None) => self.to_string(),
        };
        let mut error = serde_json::json!({"type": self.kind(), "message": message});
        if let Some(marker) = self.account_marker() {
            error["code"] = marker.into();
        }
        let body = serde_json::json!({ "error": error });
        let mut response = Response::new(Body::from(body.to_string()));
        *response.status_mut() = status;
        if let Self::Upstream {
            signal:
                UpstreamSignal {
                    retry_after: Some(seconds),
                    ..
                },
            ..
        } = &self
        {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(*seconds));
        }
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response
    }
}

impl From<PhalaError> for ProxyError {
    fn from(error: PhalaError) -> Self {
        match error {
            PhalaError::Unavailable(_) => Self::unavailable(error),
            PhalaError::Malformed(_) | PhalaError::Rejected(_) => Self::rejected(error),
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test bodies are local JSON")]
mod tests {
    use super::*;
    use crate::gateway_contract::signals_drain;
    use http_body_util::BodyExt as _;

    async fn text(error: ProxyError) -> (StatusCode, String) {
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
            let (answered, body) = text(ProxyError::upstream(status)).await;
            assert_eq!(answered, status);
            assert!(signals_drain(&body), "{body}");
        }
        let (status, body) = text(ProxyError::MissingCredential).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(signals_drain(&body), "{body}");
    }

    #[tokio::test]
    async fn an_account_status_carries_its_marker_as_the_error_code() {
        for (error, code) in [
            (
                ProxyError::upstream(StatusCode::PAYMENT_REQUIRED),
                Some("insufficient_quota"),
            ),
            (
                ProxyError::upstream(StatusCode::FORBIDDEN),
                Some("invalid_api_key"),
            ),
            (ProxyError::MissingCredential, Some("invalid_api_key")),
            (ProxyError::rejected("receipt"), None),
        ] {
            let (_, body) = text(error).await;
            let body: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(body["error"]["code"].as_str(), code, "{body}");
        }
    }

    #[tokio::test]
    async fn dependency_detail_never_reaches_the_response() {
        for error in [
            ProxyError::unavailable("RPC said insufficient_quota at https://rpc/key"),
            ProxyError::rejected("upstream said invalid_api_key"),
        ] {
            let (_, body) = text(error).await;
            assert!(!signals_drain(&body), "{body}");
            assert!(!body.contains("https://rpc"), "{body}");
        }
    }

    #[tokio::test]
    async fn verification_failures_never_read_as_an_account_failure() {
        for (error, status) in [
            (
                ProxyError::upstream(StatusCode::TOO_MANY_REQUESTS),
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (
                PhalaError::Unavailable("rpc down".to_owned()).into(),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                PhalaError::Rejected("receipt signature".to_owned()).into(),
                StatusCode::BAD_GATEWAY,
            ),
            (
                PhalaError::Malformed("receipt".to_owned()).into(),
                StatusCode::BAD_GATEWAY,
            ),
        ] {
            let (answered, body) = text(error).await;
            assert_eq!(answered, status);
            assert!(!signals_drain(&body), "{body}");
        }
    }

    #[tokio::test]
    async fn only_the_sanitized_signal_of_an_upstream_error_is_passed_on() {
        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("7"));
        headers.insert("x-upstream-detail", HeaderValue::from_static("internal"));
        let body = br#"{"error":{"code":"insufficient_quota","message":"account 42 at limit"}}"#;
        let error = ProxyError::Upstream {
            status: StatusCode::TOO_MANY_REQUESTS,
            signal: UpstreamSignal::read(&headers, body),
        };
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "7");
        assert!(!response.headers().contains_key("x-upstream-detail"));
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"]["code"], "insufficient_quota");
        assert!(!body.to_string().contains("account 42"), "{body}");
        assert!(signals_drain(&body.to_string()));

        let context = br#"{"error":{"type":"context_length_exceeded","message":"too long"}}"#;
        let signal = UpstreamSignal::read(&HeaderMap::new(), context);
        assert_eq!(signal.code, Some("context_length_exceeded"));
        for (value, body) in [
            (
                "Wed, 21 Oct 2026 07:28:00 GMT",
                &br#"{"error":{"code":"model_overloaded"}}"#[..],
            ),
            (
                "86401",
                &br#"{"error":{"code":"insufficient_quota","code":"x"}}"#[..],
            ),
            ("-1", &b"insufficient_quota"[..]),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static(value));
            assert_eq!(
                UpstreamSignal::read(&headers, body),
                UpstreamSignal::default()
            );
        }
    }

    #[tokio::test]
    async fn an_account_status_keeps_its_marker_over_a_passed_code() {
        let body = br#"{"error":{"code":"credit_balance_exhausted"}}"#;
        for (status, marker) in [
            (StatusCode::PAYMENT_REQUIRED, "insufficient_quota"),
            (StatusCode::UNAUTHORIZED, "invalid_api_key"),
            (StatusCode::FORBIDDEN, "invalid_api_key"),
            (StatusCode::TOO_MANY_REQUESTS, "credit_balance_exhausted"),
        ] {
            let error = ProxyError::Upstream {
                status,
                signal: UpstreamSignal::read(&HeaderMap::new(), body),
            };
            let (_, body) = text(error).await;
            let body: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(body["error"]["code"], marker, "{status}");
            if status != StatusCode::TOO_MANY_REQUESTS {
                assert!(signals_drain(&body.to_string()), "{status}");
            }
        }
    }
}
