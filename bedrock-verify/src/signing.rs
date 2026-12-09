use std::time::SystemTime;

use anyhow::{Context as _, Result};
use aws_credential_types::Credentials;
use aws_sigv4::{
    http_request::{sign, PayloadChecksumKind, SignableBody, SignableRequest, SigningSettings},
    sign::v4,
};

/// Sign one HTTP request with AWS Signature Version 4.
///
/// # Errors
/// Returns an error if the signing parameters or request cannot be constructed.
pub fn sign_request(request: &SigningRequest<'_>) -> Result<Vec<(String, String)>> {
    signed_headers(request, PayloadChecksumKind::NoHeader)
}

/// Sign one inference request and add its SHA-256 payload header.
///
/// # Errors
/// Returns an error if the signing parameters or request cannot be constructed.
pub fn sign_request_with_payload_checksum(
    request: &SigningRequest<'_>,
) -> Result<Vec<(String, String)>> {
    signed_headers(request, PayloadChecksumKind::XAmzSha256)
}

fn signed_headers(
    request: &SigningRequest<'_>,
    payload_checksum_kind: PayloadChecksumKind,
) -> Result<Vec<(String, String)>> {
    let SigningRequest {
        access_key_id,
        secret_access_key,
        method,
        uri,
        headers,
        body,
        region,
        service,
        time,
    } = *request;
    let identity = Credentials::new(
        access_key_id,
        secret_access_key,
        None,
        None,
        "gm-bedrock-verify",
    )
    .into();
    let mut settings = SigningSettings::default();
    settings.payload_checksum_kind = payload_checksum_kind;
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(service)
        .time(time)
        .settings(settings)
        .build()
        .context("build AWS SigV4 signing parameters")?
        .into();
    let signable = SignableRequest::new(
        method,
        uri,
        headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
        SignableBody::Bytes(body),
    )
    .context("build AWS SigV4 request")?;
    let (instructions, _) = sign(signable, &params)
        .context("sign AWS request")?
        .into_parts();
    let mut signed = headers.to_vec();
    for (name, value) in instructions.headers() {
        if let Some(existing) = signed
            .iter_mut()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
        {
            value.clone_into(&mut existing.1);
        } else {
            signed.push((name.to_owned(), value.to_owned()));
        }
    }
    Ok(signed)
}

/// Inputs for signing one AWS HTTP request.
#[derive(Clone, Copy)]
pub struct SigningRequest<'a> {
    /// AWS access key identifier.
    pub access_key_id: &'a str,
    /// AWS secret access key.
    pub secret_access_key: &'a str,
    /// HTTP method, such as `POST`.
    pub method: &'a str,
    /// Absolute request URI.
    pub uri: &'a str,
    /// Headers to include in the signed request.
    pub headers: &'a [(String, String)],
    /// Exact request payload bytes.
    pub body: &'a [u8],
    /// AWS signing region.
    pub region: &'a str,
    /// AWS signing service name.
    pub service: &'a str,
    /// Timestamp used for the signature.
    pub time: SystemTime,
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{sign_request, sign_request_with_payload_checksum, SigningRequest};

    #[expect(
        clippy::expect_used,
        reason = "a fixed SigV4 test request must produce an authorization header"
    )]
    fn authorization(uri: &str, body: &[u8], time: std::time::SystemTime) -> String {
        let headers = vec![
            (
                "host".to_owned(),
                "bedrock-runtime.us-east-2.amazonaws.com".to_owned(),
            ),
            ("content-type".to_owned(), "application/json".to_owned()),
        ];
        sign_request(&SigningRequest {
            access_key_id: "AKIATEST",
            secret_access_key: "test-secret",
            method: "POST",
            uri,
            headers: &headers,
            body,
            region: "us-east-2",
            service: "bedrock",
            time,
        })
        .expect("the request signs")
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value)
        .expect("the signer returns authorization")
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "the published example must sign or the test fails"
    )]
    fn matches_the_aws_s3_sigv4_published_test_vector() {
        #[expect(
            clippy::duration_suboptimal_units,
            reason = "the AWS vector specifies an exact UTC timestamp"
        )]
        let time = UNIX_EPOCH + Duration::from_secs(1_369_353_600);
        let headers = vec![
            (
                "host".to_owned(),
                "examplebucket.s3.amazonaws.com".to_owned(),
            ),
            ("range".to_owned(), "bytes=0-9".to_owned()),
            (
                "x-amz-content-sha256".to_owned(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
            ),
        ];
        let signed = sign_request(&SigningRequest {
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            method: "GET",
            uri: "https://examplebucket.s3.amazonaws.com/test.txt",
            headers: &headers,
            body: b"",
            region: "us-east-1",
            service: "s3",
            time,
        })
        .expect("the AWS example request signs");
        let authorization = signed
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.as_str());
        assert_eq!(
            authorization,
            Some("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")
        );
    }

    #[test]
    fn canonicalizes_query_and_signs_a_nonempty_payload() {
        let time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let body = br#"{"value":"kept"}"#;
        let canonical = authorization(
            "https://bedrock-runtime.us-east-2.amazonaws.com/openai/v1/chat/completions?a=first&z=last",
            body,
            time,
        );
        let reordered = authorization(
            "https://bedrock-runtime.us-east-2.amazonaws.com/openai/v1/chat/completions?z=last&a=first",
            body,
            time,
        );
        let without_query = authorization(
            "https://bedrock-runtime.us-east-2.amazonaws.com/openai/v1/chat/completions",
            body,
            time,
        );
        let without_payload = authorization(
            "https://bedrock-runtime.us-east-2.amazonaws.com/openai/v1/chat/completions?a=first&z=last",
            b"",
            time,
        );

        assert_eq!(canonical, reordered);
        assert_ne!(canonical, without_query);
        assert_ne!(canonical, without_payload);
        assert!(canonical.contains("SignedHeaders=content-type;host;x-amz-date"));
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "the published AWS vector must sign to its documented header"
    )]
    fn matches_the_aws_get_vanilla_sigv4_test_vector() {
        #[expect(
            clippy::duration_suboptimal_units,
            reason = "the AWS vector specifies an exact UTC timestamp"
        )]
        let time = UNIX_EPOCH + Duration::from_secs(1_440_938_160);
        let headers = vec![("host".to_owned(), "example.amazonaws.com".to_owned())];
        let signed = sign_request(&SigningRequest {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            method: "GET",
            uri: "https://example.amazonaws.com/",
            headers: &headers,
            body: b"",
            region: "us-east-1",
            service: "service",
            time,
        })
        .expect("the published AWS request signs");
        let authorization = signed
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.as_str());
        assert_eq!(
            authorization,
            Some("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")
        );
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "the inference helper must produce headers for this fixed request"
    )]
    fn inference_signing_adds_the_payload_checksum_header() {
        #[expect(
            clippy::duration_suboptimal_units,
            reason = "the AWS vector specifies an exact UTC timestamp"
        )]
        let time = UNIX_EPOCH + Duration::from_secs(1_440_938_160);
        let headers = vec![
            ("host".to_owned(), "example.amazonaws.com".to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
        ];
        let signed = sign_request_with_payload_checksum(&SigningRequest {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            method: "POST",
            uri: "https://example.amazonaws.com/",
            headers: &headers,
            body: br#"{"model":"example"}"#,
            region: "us-east-1",
            service: "bedrock",
            time,
        })
        .expect("the inference request signs");
        assert!(signed
            .iter()
            .any(|(name, _)| name == "x-amz-content-sha256"));
        assert!(signed.iter().any(|(name, _)| name == "x-amz-date"));
        assert!(signed.iter().any(|(name, _)| name == "authorization"));
    }
}
