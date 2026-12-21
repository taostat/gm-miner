use std::io::ErrorKind;

use reqwest::StatusCode;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationFailureKind {
    Transient,
    Definitive,
}

#[derive(Debug, Error)]
pub enum VerificationError {
    #[error("AWS request signing failed")]
    Signing(#[source] anyhow::Error),
    #[error("AWS request failed")]
    Transport(#[source] reqwest::Error),
    #[error("AWS response body could not be read")]
    Body(#[source] reqwest::Error),
    #[error("AWS response body exceeded the verifier limit")]
    BodyTooLarge,
    #[error("AWS response could not be decoded")]
    Decode(#[source] serde_json::Error),
    #[error("AWS returned HTTP {status} (service code: {code:?})")]
    HttpStatus {
        status: StatusCode,
        code: Option<String>,
        body_codes: Vec<String>,
        decodable: bool,
        body_is_object: bool,
    },
    #[error("AWS response was not valid STS identity XML")]
    StsXml,
    #[error("CloudTrail history response is malformed ({0})")]
    CloudTrailMalformed(&'static str),
    #[error("the CloudTrail verification anchor is outside the supported event-history range")]
    CloudTrailAnchorUnavailable,
    #[error("the CloudTrail verification anchor is later than the current time")]
    CloudTrailFutureAnchor,
    #[error("AWS Chat Completions response did not contain a model identifier")]
    MalformedChatCompletion,
    #[error("AWS Anthropic Messages response did not contain a model identifier")]
    MalformedAnthropicMessages,
    #[error("invalid region name")]
    InvalidRegion,
    #[error("invalid Bedrock inference profile selector")]
    InvalidSelector,
    #[error("Bedrock verification found account policy violations:\n{0}")]
    Findings(String),
    #[error("Bedrock verification could not complete: {0}")]
    Incomplete(String),
}

impl VerificationError {
    pub(crate) fn status(
        status: StatusCode,
        code: Option<String>,
        body_codes: Vec<String>,
        decodable: bool,
        body_is_object: bool,
    ) -> Self {
        // Show the denial that determined the outcome even when the header
        // suggests throttling. Otherwise keep the usual header precedence.
        let code = permission_denial_code(code.as_deref(), &body_codes)
            .map(str::to_owned)
            .or(code);
        Self::HttpStatus {
            status,
            code,
            body_codes,
            decodable,
            body_is_object,
        }
    }

    #[cfg(test)]
    pub(crate) fn is_service_code(&self, expected: &str) -> bool {
        match self {
            Self::HttpStatus { code, .. } => code.as_deref() == Some(expected),
            _ => false,
        }
    }

    pub(crate) fn is_absence_response(
        &self,
        expected_status: StatusCode,
        expected_code: &str,
    ) -> bool {
        matches!(
            self,
            Self::HttpStatus {
                status,
                code: Some(code),
                body_codes,
                decodable: true,
                body_is_object: true,
            } if *status == expected_status
                && code == expected_code
                && body_codes.iter().all(|body_code| body_code == code)
        )
    }
}

/// Classify errors using the same rule as the Azure verifier: a known AWS
/// denial or invalid request is definitive; throttling, server failures and
/// incomplete responses remain retryable.
#[must_use]
pub fn classify_verification_error(error: &anyhow::Error) -> VerificationFailureKind {
    for cause in error.chain() {
        if let Some(verification_error) = cause.downcast_ref::<VerificationError>() {
            return classify(verification_error);
        }
        if let Some(reqwest_error) = cause.downcast_ref::<reqwest::Error>() {
            if reqwest_error.is_timeout()
                || reqwest_error.is_connect()
                || reqwest_error.is_decode()
                || reqwest_error.status().is_some_and(status_is_transient)
                || is_dropped_connection(reqwest_error)
            {
                return VerificationFailureKind::Transient;
            }
        }
    }
    VerificationFailureKind::Definitive
}

pub(crate) fn classify(error: &VerificationError) -> VerificationFailureKind {
    match error {
        VerificationError::Transport(_)
        | VerificationError::Body(_)
        | VerificationError::BodyTooLarge
        | VerificationError::Decode(_)
        | VerificationError::StsXml
        | VerificationError::MalformedChatCompletion
        | VerificationError::MalformedAnthropicMessages
        | VerificationError::Incomplete(_) => VerificationFailureKind::Transient,
        VerificationError::HttpStatus {
            status,
            code,
            body_codes,
            decodable,
            ..
        } => {
            if is_permission_denial(*status, code.as_deref(), body_codes) {
                return VerificationFailureKind::Definitive;
            }
            if status_is_transient(*status) || service_code_is_transient(code.as_deref()) {
                return VerificationFailureKind::Transient;
            }
            if !decodable {
                return VerificationFailureKind::Transient;
            }
            VerificationFailureKind::Definitive
        }
        VerificationError::Signing(_)
        | VerificationError::InvalidRegion
        | VerificationError::InvalidSelector
        | VerificationError::CloudTrailMalformed(_)
        | VerificationError::CloudTrailAnchorUnavailable
        | VerificationError::CloudTrailFutureAnchor
        | VerificationError::Findings(_) => VerificationFailureKind::Definitive,
    }
}

/// AWS error codes that mean the credential may not make the call. A
/// verifier that cannot read a setting cannot vouch for it, so these are
/// definitive whatever HTTP status carries them.
const PERMISSION_DENIAL_CODES: &[&str] = &[
    "AccessDenied",
    "AccessDeniedException",
    "AuthFailure",
    "AuthorizationError",
    "AuthorizationErrorException",
    "ExpiredToken",
    "ExpiredTokenException",
    "IncompleteSignature",
    "IncompleteSignatureException",
    "InvalidClientTokenId",
    "InvalidSignatureException",
    "MissingAuthenticationToken",
    "MissingAuthenticationTokenException",
    "NotAuthorized",
    "NotAuthorizedException",
    "SignatureDoesNotMatch",
    "UnauthorizedException",
    "UnauthorizedOperation",
    "UnrecognizedClientException",
];

pub(crate) fn is_named_permission_denial_code(code: &str) -> bool {
    PERMISSION_DENIAL_CODES.contains(&code)
}

pub(crate) fn is_explicit_authorization_denial_code(code: &str) -> bool {
    matches!(
        code,
        "AccessDenied"
            | "AccessDeniedException"
            | "NotAuthorized"
            | "NotAuthorizedException"
            | "UnauthorizedOperation"
    )
}

/// Whether an AWS error response refuses the credential: HTTP 401 or 403, or
/// a permission-denial code in the error type header or the body.
pub(crate) fn is_permission_denial(
    status: StatusCode,
    code: Option<&str>,
    body_codes: &[String],
) -> bool {
    matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
        || permission_denial_code(code, body_codes).is_some()
}

fn permission_denial_code<'a>(code: Option<&'a str>, body_codes: &'a [String]) -> Option<&'a str> {
    code.into_iter()
        .chain(body_codes.iter().map(String::as_str))
        .find(|value| is_named_permission_denial_code(value))
}

fn service_code_is_transient(code: Option<&str>) -> bool {
    code.is_some_and(|value| {
        matches!(
            value,
            "ThrottlingException" | "TooManyRequestsException" | "RequestLimitExceeded"
        )
    })
}

fn status_is_transient(status: StatusCode) -> bool {
    status.is_server_error()
        || matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT
        )
}

fn is_dropped_connection(error: &reqwest::Error) -> bool {
    std::iter::successors(std::error::Error::source(error), |cause| cause.source())
        .any(cause_is_dropped_connection)
}

fn cause_is_dropped_connection(cause: &(dyn std::error::Error + 'static)) -> bool {
    if let Some(io_error) = cause.downcast_ref::<std::io::Error>() {
        return matches!(
            io_error.kind(),
            ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::BrokenPipe
                | ErrorKind::UnexpectedEof
        );
    }
    cause
        .downcast_ref::<hyper::Error>()
        .is_some_and(hyper::Error::is_incomplete_message)
}

#[cfg(test)]
mod tests {
    use anyhow::anyhow;

    use super::{classify_verification_error, VerificationError, VerificationFailureKind as Kind};

    #[test]
    fn http_classification_rules_are_explicit() {
        for status in [
            reqwest::StatusCode::UNAUTHORIZED,
            reqwest::StatusCode::FORBIDDEN,
            reqwest::StatusCode::NOT_FOUND,
            reqwest::StatusCode::BAD_REQUEST,
        ] {
            let error = anyhow!(VerificationError::status(
                status,
                None,
                Vec::new(),
                true,
                false,
            ));
            assert_eq!(classify_verification_error(&error), Kind::Definitive);
        }
        for status in [
            reqwest::StatusCode::REQUEST_TIMEOUT,
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            reqwest::StatusCode::BAD_GATEWAY,
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let error = anyhow!(VerificationError::status(
                status,
                None,
                Vec::new(),
                true,
                false,
            ));
            assert_eq!(classify_verification_error(&error), Kind::Transient);
        }
        let denied = anyhow!(VerificationError::status(
            reqwest::StatusCode::BAD_REQUEST,
            Some("AccessDeniedException".to_owned()),
            Vec::new(),
            true,
            false,
        ));
        assert_eq!(classify_verification_error(&denied), Kind::Definitive);
        let throttled = anyhow!(VerificationError::status(
            reqwest::StatusCode::BAD_REQUEST,
            Some("TooManyRequestsException".to_owned()),
            Vec::new(),
            true,
            false,
        ));
        assert_eq!(classify_verification_error(&throttled), Kind::Transient);
        let undecodable = anyhow!(VerificationError::status(
            reqwest::StatusCode::NOT_FOUND,
            None,
            Vec::new(),
            false,
            false,
        ));
        assert_eq!(classify_verification_error(&undecodable), Kind::Transient);
    }

    /// Revoking a check permission must fail the check, never read as a
    /// retryable outage, whatever status and body shape carry the denial.
    #[test]
    fn permission_denials_are_definitive_under_any_status() {
        for code in super::PERMISSION_DENIAL_CODES {
            for status in [
                reqwest::StatusCode::BAD_REQUEST,
                reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                reqwest::StatusCode::TOO_MANY_REQUESTS,
            ] {
                for decodable in [true, false] {
                    let in_header = anyhow!(VerificationError::status(
                        status,
                        Some((*code).to_owned()),
                        Vec::new(),
                        decodable,
                        false,
                    ));
                    assert_eq!(
                        classify_verification_error(&in_header),
                        Kind::Definitive,
                        "{code} in the header under {status}"
                    );
                    let in_body = anyhow!(VerificationError::status(
                        status,
                        None,
                        vec![(*code).to_owned()],
                        decodable,
                        true,
                    ));
                    assert_eq!(
                        classify_verification_error(&in_body),
                        Kind::Definitive,
                        "{code} in the body under {status}"
                    );
                }
            }
        }
    }

    #[test]
    fn arbitrary_errors_remain_definitive() {
        assert_eq!(
            classify_verification_error(&anyhow!("invalid verifier configuration")),
            Kind::Definitive
        );
    }
}
