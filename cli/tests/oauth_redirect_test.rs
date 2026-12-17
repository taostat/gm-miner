#![expect(
    clippy::expect_used,
    reason = "test assertions intentionally panic on unexpected values"
)]

use gm_miner_cli::auth;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const REDIRECTS: [u16; 6] = [300, 301, 302, 303, 307, 308];

async fn redirect_servers(status: u16, endpoint: &str) -> (MockServer, MockServer) {
    let source = MockServer::start().await;
    let destination = MockServer::start().await;
    let location = format!("http://localhost:{}/receiver", destination.address().port());

    Mock::given(method("POST"))
        .and(path(endpoint))
        .respond_with(
            ResponseTemplate::new(status)
                .insert_header("Location", location)
                .set_body_json(serde_json::json!({"error": "authorization_pending"})),
        )
        // A second poll gets a 404 instead of waiting for the device code to expire.
        .up_to_n_times(1)
        .expect(1)
        .mount(&source)
        .await;

    (source, destination)
}

async fn assert_request_count(server: &MockServer, expected: usize) {
    let requests = server
        .received_requests()
        .await
        .expect("mock records requests");
    assert_eq!(requests.len(), expected, "requests to {}", server.uri());
}

fn assert_redirect_error(error: &anyhow::Error, status: u16, field: &str) {
    let message = error.to_string();
    assert!(message.contains(&status.to_string()), "{message}");
    assert!(message.contains("redirect"), "{message}");
    assert!(
        message.contains("/auth/config") && message.contains(field),
        "{message}"
    );
    assert!(!message.contains("authorization_pending"), "{message}");
}

async fn device_login(source: &MockServer) -> anyhow::Result<auth::TokenResponse> {
    auth::device_login(
        &format!("{}/device/code", source.uri()),
        &format!("{}/token", source.uri()),
        "gm-miner-cli",
        &["openid".to_owned()],
        false,
    )
    .await
}

#[tokio::test]
async fn refresh_does_not_follow_redirects() {
    for status in REDIRECTS {
        let (source, destination) = redirect_servers(status, "/token").await;
        let error = auth::refresh_token(
            &format!("{}/token", source.uri()),
            "gm-miner-cli",
            "stored-refresh-token",
        )
        .await
        .expect_err("a redirect must stop the refresh");

        assert_request_count(&source, 1).await;
        assert_request_count(&destination, 0).await;
        assert_redirect_error(&error, status, "token_url");
    }
}

#[tokio::test]
async fn device_authorization_does_not_follow_redirects() {
    for status in REDIRECTS {
        let (source, destination) = redirect_servers(status, "/device/code").await;
        let error = device_login(&source)
            .await
            .expect_err("a redirect must stop device authorization");

        assert_request_count(&source, 1).await;
        assert_request_count(&destination, 0).await;
        assert_redirect_error(&error, status, "device_code_url");
    }
}

#[tokio::test]
async fn device_token_poll_stops_on_redirect_even_when_body_says_pending() {
    for status in REDIRECTS {
        let (source, destination) = redirect_servers(status, "/token").await;
        Mock::given(method("POST"))
            .and(path("/device/code"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code": "stored-device-code",
                "user_code": "ABCD-1234",
                "verification_uri": "https://auth.example.com/device",
                "interval": 0,
            })))
            .expect(1)
            .mount(&source)
            .await;

        let error = device_login(&source)
            .await
            .expect_err("a redirect must stop polling");

        assert_request_count(&source, 2).await;
        assert_request_count(&destination, 0).await;
        assert_redirect_error(&error, status, "token_url");
    }
}
