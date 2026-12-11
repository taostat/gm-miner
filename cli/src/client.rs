//! Registry API client with JWT bearer auth.
//!
//! The access token is kept fresh before the client is built:
//! `main::ensure_fresh_token` refreshes an expired token via the OAuth
//! `refresh_token` grant (falling back to the device flow), so by the time a
//! `RegistryClient` issues a request the token is valid. A 401 here is a
//! backstop and still surfaces as "authentication expired".

use anyhow::{bail, Context, Result};
use reqwest::{Client, Method, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    config::Config,
    types::{PayoutAddressChallenge, PayoutAddressStatus},
};

pub const VIDEO_JOBS_HEADER: &str = "x-gm-video-jobs";
pub const PAYOUT_ADDRESS_ERROR_CODE_PREFIX: &str = "error=";
pub const PAYOUT_ADDRESS_BAD_SIGNATURE_CODE: &str = "bad_signature";

fn advertise_capabilities(
    request: reqwest::RequestBuilder,
    method: &Method,
    path: &str,
) -> reqwest::RequestBuilder {
    match (method, path) {
        (&Method::GET, "/products") => request
            .header(VIDEO_JOBS_HEADER, "1")
            .query(&[("include_audio_output_only", "true")]),
        (&Method::POST, "/miners/products") => {
            request.header(PRICE_INCREASE_SCHEDULING_HEADER, "1")
        }
        _ => request,
    }
}

/// Auth configuration returned by `GET /auth/config`.
///
/// The CLI fetches this before running the device-code flow so all OAuth
/// endpoints and the client identity come from the registry at runtime rather
/// than being baked into the binary.
#[derive(Debug, Deserialize)]
pub struct AuthConfig {
    pub device_code_url: String,
    pub token_url: String,
    pub client_id: String,
    pub scopes: Vec<String>,
}

/// Build a one-shot HTTP client with the gmcli user-agent and a 30 s timeout —
/// the shared shape for every gmcli request, so the timeout, user-agent, and
/// redirect policy are set in exactly one place.
///
/// Redirects are never followed. The streaming probe carries the worker's
/// `x-gm-node-key` to a miner-controlled endpoint, and `reqwest` keeps custom
/// headers across a cross-host redirect (it only strips `Authorization` /
/// `Cookie` / `Proxy-Authorization`). A 3xx from a compromised or MITM'd
/// upstream would otherwise resend the node secret to the redirect target. No
/// gmcli request — registry API or probe — has a legitimate reason to redirect.
///
/// # Errors
/// Returns an error if the TLS stack cannot be initialised.
pub fn build_http_client() -> Result<Client> {
    Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .user_agent(concat!("gmcli/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("build http client")
}

/// Build an HTTP client for probing a miner CVM's own data-plane endpoint —
/// the `-8080s` RA-TLS passthrough route `gmcli check-streaming` (and
/// deploy's post-deploy streaming self-test) sends provider probes to.
///
/// That endpoint terminates TLS with a certificate dstack mints inside the
/// enclave via its `GetTlsKey` RPC (see `attestd::ratls`'s module doc):
/// self-signed and bound to a TDX quote, not CA-issued. A normal
/// certificate-verifying client always fails against it with "self signed
/// certificate in certificate chain", so this client disables certificate
/// verification. That is an accepted trade-off *only* in this narrow context,
/// for two reasons:
///
/// 1. The request is aimed only at a CVM gmcli itself deployed:
///    `gmcli deploy` verified this CVM's `compose_hash` and `os_image_hash`
///    against the registry's approved `ImageVersion` list via the trusted
///    Phala Cloud API (see `deploy::hashes::verify_hashes`), and
///    `check-streaming` sends only to the endpoint whose host names the
///    `app_id` tracked for the worker (`workers::endpoint_serves_cvm`), never
///    to an arbitrary endpoint the registry names. Trust in the CVM comes from
///    those checks, not from this HTTPS connection. Verifying the RA-TLS
///    certificate here would need the TDX quote verification the gateway
///    runs, which gmcli does not carry.
/// 2. Real buyer traffic never goes through this client or trusts it: the
///    production gateway performs the full RA-TLS verification described in
///    `attestd::ratls` (quote validation via `dcap-qvl`, event-log replay)
///    before trusting this same endpoint for buyer traffic. Disabling
///    verification here weakens one operator-run diagnostic, not the path
///    buyers are served on.
///
/// The residual risk is real and deliberately accepted: every request sent
/// with this client carries the per-worker `GM_NODE_SECRET` as
/// `x-gm-node-key`, so an attacker able to intercept the operator's
/// connection to the CVM can present any certificate, have it accepted, and
/// harvest that secret — which is what the CVM's envoy checks before serving
/// traffic on the operator's upstream provider keys. The node secret does
/// *not* protect this connection; it is exposed over it. Closing the gap
/// means verifying the presented certificate against the CVM's TDX quote
/// (what the gateway does), not adding another header.
///
/// Same timeout, user-agent, and no-redirect policy as [`build_http_client`]
/// (see its doc comment for why redirects are disabled — it applies equally
/// here). **Never use this client for the registry API or any other
/// request** — only for hitting a miner CVM's own data-plane endpoint that
/// gmcli has already hash-verified.
///
/// # Errors
/// Returns an error if the TLS stack cannot be initialised.
pub fn build_data_plane_probe_client() -> Result<Client> {
    Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .user_agent(concat!("gmcli/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        // Streaming diagnostics can trigger billable upstream work. Do not
        // replay a request after an HTTP/2 protocol NACK or reuse an idle
        // connection for another probe.
        .http1_only()
        .pool_max_idle_per_host(0)
        .retry(reqwest::retry::never())
        .danger_accept_invalid_certs(true)
        .build()
        .context("build data-plane probe http client")
}

fn is_loopback(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || unbracketed
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Parse a URL that will receive credentials (a registry base URL or an OAuth
/// endpoint), requiring `https` (plain `http` only to a loopback host, for
/// local registries and tests).
///
/// # Errors
/// Returns an error when the URL does not parse, has no host, or uses any
/// scheme other than `https` for a non-loopback host.
pub fn require_secure_credential_url(api_url: &str) -> Result<reqwest::Url> {
    let url =
        reqwest::Url::parse(api_url).with_context(|| format!("{api_url:?} is not a valid URL"))?;
    let secure = match url.scheme() {
        "https" => url.host().is_some(),
        "http" => is_loopback(&url),
        _ => false,
    };
    if !secure {
        bail!(
            "refusing to send credentials to {api_url}: it must use https \
             (plain http is allowed only for localhost)"
        );
    }
    Ok(url)
}

/// Check that the active network's stored tokens may be sent to `api_url`.
///
/// Tokens are bound to the registry they were issued through
/// ([`Config::credential_registry_url`]). A `--api-url` / `GM_REGISTRY_URL`
/// override for another origin gets no credentials at all — neither the
/// access token nor a refresh — until the operator logs in to it.
///
/// # Errors
/// Returns an actionable error when `api_url` is insecure or is a different
/// origin (scheme, host and port) from the registry the tokens belong to.
pub fn ensure_credentials_may_go_to(config: &Config, api_url: &str) -> Result<()> {
    let target = require_secure_credential_url(api_url)?;
    let issued = config.credential_registry_url();
    let issued_origin = reqwest::Url::parse(&issued).map(|url| url.origin()).ok();
    if issued_origin.as_ref() != Some(&target.origin()) {
        bail!(
            "refusing to send your stored {network} credentials to {api_url}: they were \
             issued for {issued}. To use that registry, run `gmcli login --api-url {api_url}`; \
             otherwise drop `--api-url` and unset GM_REGISTRY_URL.",
            network = config.resolved_network(),
        );
    }
    Ok(())
}

/// Fetch OAuth configuration from the registry.
///
/// Unauthenticated `GET {api_url}/auth/config`. Called by `gmcli login`
/// before the device-code flow starts.
///
/// # Errors
/// Returns an error if the request fails or the response cannot be parsed.
pub async fn get_auth_config(api_url: &str) -> Result<AuthConfig> {
    let client = build_http_client()?;

    let url = format!("{api_url}/auth/config");
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("GET /auth/config failed ({status}): {body}");
    }

    let auth_config = resp
        .json::<AuthConfig>()
        .await
        .context("parse /auth/config response")?;
    // The device code and the refresh token are posted to these endpoints.
    for endpoint in [&auth_config.device_code_url, &auth_config.token_url] {
        require_secure_credential_url(endpoint)
            .with_context(|| format!("OAuth endpoint from {url}"))?;
    }
    Ok(auth_config)
}

/// Cheapest authenticated endpoint on the registry — used by the deploy
/// command's auth preflight. Returns the caller's current miner block
/// (or 404 if the miner has never registered). Exposed as a constant so
/// the preflight and `gmcli status` agree on the URL.
pub const ME_PATH: &str = "/miners/me";

/// Registry endpoint whose capability list gates cloud-backed registration
/// and product declaration.
pub const CAPABILITIES_PATH: &str = "/capabilities";
/// JSON field returned by [`CAPABILITIES_PATH`].
pub const CAPABILITIES_FIELD: &str = "capabilities";
/// Registry-side admission capability for model-echo-backed cloud bindings.
pub const UPSTREAM_MODEL_ECHO_CAPABILITY: &str = "upstream-model-echo";
/// Registry capability required by the miner payout-address routes.
pub const PAYOUT_ADDRESS_CAPABILITY: &str = "payout-address";
/// Challenge endpoint for the miner's coldkey-authorised payout address.
pub const PAYOUT_ADDRESS_CHALLENGE_PATH: &str = "/miners/me/payout-address/challenge";
/// Current, pending and historical payout address endpoint.
pub const PAYOUT_ADDRESS_PATH: &str = "/miners/me/payout-address";

/// Opt into successful, structured responses for queued price increases.
pub const PRICE_INCREASE_SCHEDULING_HEADER: &str = "x-gm-price-increase-scheduling";

/// Validate the registry capability payload and report whether it contains the
/// requested capability. Every array member must be a string: accepting a
/// mixed JSON array would make a malformed response look like an authoritative
/// capability list.
///
/// # Errors
/// Returns an error when the capability field is missing or any array member
/// is not a string.
pub fn capability_is_advertised(payload: &Value, capability: &str) -> Result<bool> {
    let Some(values) = payload.get(CAPABILITIES_FIELD).and_then(Value::as_array) else {
        bail!("registry capability response is missing JSON field '{CAPABILITIES_FIELD}'");
    };
    let mut advertised = false;
    for value in values {
        let Some(value) = value.as_str() else {
            bail!(
                "registry capability response field '{CAPABILITIES_FIELD}' contains a non-string entry"
            );
        };
        advertised |= value == capability;
    }
    Ok(advertised)
}

pub struct RegistryClient {
    pub config: Config,
    client: Client,
}

impl RegistryClient {
    /// Create a new registry client using the provided config.
    ///
    /// # Panics
    /// Panics if the underlying TLS stack cannot be initialized (extremely rare;
    /// would indicate a system-level misconfiguration).
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "only fails on TLS init — system-level misconfiguration"
    )]
    pub fn new(config: Config) -> Self {
        let client =
            build_http_client().expect("build reqwest client — system TLS must be available");
        Self { config, client }
    }

    fn access_token(&self) -> Option<&str> {
        self.config
            .active_tokens()
            .and_then(|t| t.access_token.as_deref())
    }

    fn api_url(&self) -> String {
        self.config.api_url()
    }

    async fn send(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Response> {
        let api_url = self.api_url();
        let url = format!("{api_url}{path}");
        let token = self
            .access_token()
            .ok_or_else(|| anyhow::anyhow!("not logged in — run `gmcli login` first"))?;
        ensure_credentials_may_go_to(&self.config, &api_url)?;
        let mut request = self.client.request(method.clone(), &url).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = advertise_capabilities(request, &method, path)
            .send()
            .await
            .with_context(|| format!("{method} {url}"))?;
        if response.status() == StatusCode::UNAUTHORIZED {
            bail!("authentication expired — run `gmcli login` again");
        }
        Ok(response)
    }

    /// Issue an authenticated GET request to the registry.
    ///
    /// # Errors
    /// Returns an error if the access token is missing, the request fails,
    /// or the server returns 401.
    pub async fn get(&mut self, path: &str) -> Result<Response> {
        self.send(Method::GET, path, None).await
    }

    /// Issue an unauthenticated GET request to a public registry endpoint.
    ///
    /// The request uses this client's configured registry URL and HTTP client,
    /// but never attaches the miner JWT.
    ///
    /// # Errors
    /// Returns an error if the request cannot be sent.
    pub async fn get_public(&self, path: &str) -> Result<Response> {
        let url = format!("{}{path}", self.api_url());
        self.client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))
    }

    /// Issue an authenticated POST request with a JSON body.
    ///
    /// # Errors
    /// Returns an error if the access token is missing, the request fails,
    /// or the server returns 401.
    pub async fn post(&mut self, path: &str, body: &Value) -> Result<Response> {
        self.send(Method::POST, path, Some(body)).await
    }

    /// Issue an authenticated PUT request with a JSON body.
    ///
    /// # Errors
    /// Returns an error if the access token is missing, the request fails,
    /// or the server returns 401. Request bodies are never included in errors.
    pub async fn put(&mut self, path: &str, body: &Value) -> Result<Response> {
        self.send(Method::PUT, path, Some(body)).await
    }

    /// Issue an authenticated DELETE request to the registry.
    ///
    /// # Errors
    /// Returns an error if the access token is missing, the request fails,
    /// or the server returns 401.
    pub async fn delete(&mut self, path: &str) -> Result<Response> {
        self.send(Method::DELETE, path, None).await
    }

    /// Ask the registry to create a coldkey-signing challenge for an
    /// address. The registry normalises the address and builds the exact
    /// signed message; the CLI never constructs it.
    ///
    /// # Errors
    /// Returns an error for authentication, transport, registry or malformed
    /// response failures.
    pub async fn create_payout_address_challenge(
        &mut self,
        address: &str,
    ) -> Result<PayoutAddressChallenge> {
        let response = self
            .post(
                PAYOUT_ADDRESS_CHALLENGE_PATH,
                &serde_json::json!({"chain": "base", "address": address}),
            )
            .await?;
        payout_address_json(response, "create payout-address challenge").await
    }

    /// Submit the operator-provided coldkey signature. gmcli does not sign
    /// and never invokes btcli for signing.
    ///
    /// # Errors
    /// Returns an error for authentication, transport, registry or malformed
    /// response failures.
    pub async fn confirm_payout_address(&mut self, signature: &str) -> Result<PayoutAddressStatus> {
        let response = self
            .put(
                PAYOUT_ADDRESS_PATH,
                &serde_json::json!({"signature": signature}),
            )
            .await?;
        payout_address_json(response, "confirm payout address").await
    }

    /// Read the miner's current, pending and historical payout addresses.
    ///
    /// # Errors
    /// Returns an error for authentication, transport, registry or malformed
    /// response failures.
    pub async fn get_payout_address(&mut self) -> Result<PayoutAddressStatus> {
        let response = self.get(PAYOUT_ADDRESS_PATH).await?;
        payout_address_json(response, "read payout address").await
    }

    /// Cheap authenticated probe used by `gmcli deploy` before any
    /// expensive CVM work. A missing access token surfaces as "not logged
    /// in" and a 401 response surfaces as "authentication expired" — both
    /// from `get` itself. Any non-auth error (e.g. registry 404 because
    /// the miner has never registered, or a 5xx) is *not* a preflight
    /// failure: the eventual `register-image` call would catch those with
    /// more context, so we let them through.
    ///
    /// Before the network probe this also checks the stored
    /// `token_expires_at`: a `deploy` runs many minutes of CVM work before
    /// its trailing `register-image` call, so a token that is valid now but
    /// expires mid-deploy must be caught up front rather than after all the
    /// irreversible CVM work.
    ///
    /// # Errors
    /// Returns an error for a missing token, a stored token that is expired
    /// or about to expire, or a 401 from the registry. The caller does not
    /// need to inspect the response body.
    pub async fn preflight_auth(&mut self) -> Result<()> {
        // Fail fast on a token that is expired or expires within the deploy
        // window — before any registry round-trip or CVM work.
        if self
            .config
            .active_tokens()
            .is_some_and(crate::config::TokenEntry::is_expired_or_near)
        {
            bail!(
                "authentication token has expired (or expires within \
                 {}s) — run `gmcli login` again before deploying",
                crate::config::TOKEN_EXPIRY_MARGIN_SECS
            );
        }

        let _resp = self
            .get(ME_PATH)
            .await
            .context("authentication preflight (GET /miners/me)")?;
        Ok(())
    }

    /// Require a capability advertised by the registry before sending a
    /// registration or declaration that depends on it.
    ///
    /// A 404 or a successful list that omits the capability means it is not
    /// advertised. Other HTTP failures and malformed responses remain errors
    /// so optional callers can distinguish an unavailable registry from an
    /// older one.
    ///
    /// # Errors
    /// Returns an error when the endpoint cannot be read, does not return a
    /// successful JSON capability list, or does not contain `capability`.
    pub async fn require_capability(&mut self, capability: &str) -> Result<()> {
        let response = self.get(CAPABILITIES_PATH).await?;
        let status = response.status();
        if !status.is_success() {
            if status == StatusCode::NOT_FOUND {
                return Err(capability_missing_error(
                    capability,
                    &format!("GET {CAPABILITIES_PATH} returned {status}"),
                ));
            }
            bail!("GET {CAPABILITIES_PATH} failed ({status})");
        }
        let body = response
            .text()
            .await
            .context("read registry capability response")?;
        let payload: Value = serde_json::from_str(&body).with_context(|| {
            format!("registry capability response from {CAPABILITIES_PATH} is not valid JSON")
        })?;
        let advertised = capability_is_advertised(&payload, capability).map_err(|error| {
            anyhow::anyhow!(
                "registry does not advertise capability '{capability}': malformed capability response: {error}"
            )
        })?;
        if !advertised {
            return Err(capability_missing_error(
                capability,
                &format!("'{capability}' is absent from {CAPABILITIES_PATH}"),
            ));
        }
        Ok(())
    }
}

fn capability_missing_error(capability: &str, detail: &str) -> anyhow::Error {
    if capability == PAYOUT_ADDRESS_CAPABILITY {
        anyhow::anyhow!("this registry does not support payout addresses yet ({detail})")
    } else {
        anyhow::anyhow!("registry does not advertise capability '{capability}': {detail}")
    }
}

async fn payout_address_json<T: DeserializeOwned>(
    response: Response,
    operation: &str,
) -> Result<T> {
    let status = response.status();
    let body = response
        .text()
        .await
        .context("read payout-address registry response")?;
    if !status.is_success() {
        return Err(payout_address_error(operation, status, &body));
    }
    serde_json::from_str(&body).with_context(|| {
        format!("invalid payout-address response from the registry during {operation}")
    })
}

fn payout_address_error(operation: &str, status: StatusCode, body: &str) -> anyhow::Error {
    let payload = serde_json::from_str::<Value>(body).ok();
    let code = payload
        .as_ref()
        .and_then(|value| value.get("detail"))
        .and_then(|detail| detail.get("code"))
        .and_then(Value::as_str);
    let action = match code {
        Some("bad_checksum") => {
            "Use a valid EIP-55 address, then run `gmcli payout-address set <0x…>` again."
        }
        Some("invalid_address") => {
            concat!(
                "Use a 0x-prefixed 40-hex-digit address that is not the zero address ",
                "or the USDC token contract, then run `gmcli payout-address set <0x…>` again."
            )
        }
        Some("hotkey_not_on_chain") => {
            concat!(
                "The hotkey has no owner on this network; check ",
                "`--network mainnet|testnet` and register the hotkey first."
            )
        }
        Some("chain_owner_unavailable") => {
            "The registry could not read the chain owner; retry shortly."
        }
        Some("no_pending_challenge") => {
            "Request a fresh challenge with `gmcli payout-address set <0x…>`."
        }
        Some("challenge_expired") => {
            "The challenge expired; request a fresh one with `gmcli payout-address set <0x…>`."
        }
        Some(PAYOUT_ADDRESS_BAD_SIGNATURE_CODE) => {
            concat!(
                "Check that the exact message was signed by the current coldkey, then run ",
                "`gmcli payout-address confirm <signature>` again before expiry."
            )
        }
        Some("coldkey_changed") => {
            concat!(
                "The challenge was consumed because the hotkey owner changed; ",
                "request a new challenge and sign it with the current coldkey."
            )
        }
        _ => "The registry returned an unrecognised error; retry or contact the registry operator.",
    };
    let detail = code.map_or_else(
        || "registry supplied no string error code".to_owned(),
        |code| {
            format!(
                "{PAYOUT_ADDRESS_ERROR_CODE_PREFIX}{}",
                crate::notifications::escape_controls(code)
            )
        },
    );
    anyhow::anyhow!("{operation} failed ({status}). {action} Registry response: {detail}")
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test assertions intentionally panic on unexpected values"
)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use reqwest::StatusCode;
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::{
        build_data_plane_probe_client, build_http_client, ensure_credentials_may_go_to,
        payout_address_error, require_secure_credential_url, RegistryClient, CAPABILITIES_PATH,
        PAYOUT_ADDRESS_BAD_SIGNATURE_CODE, PAYOUT_ADDRESS_ERROR_CODE_PREFIX,
        UPSTREAM_MODEL_ECHO_CAPABILITY,
    };
    use crate::config::{Config, NetworkEntry, TokenEntry};
    use wiremock::matchers::method;

    #[test]
    fn every_payout_registry_code_has_actionable_guidance() {
        let cases = [
            (
                "bad_checksum",
                StatusCode::UNPROCESSABLE_ENTITY,
                "valid EIP-55 address",
            ),
            (
                "invalid_address",
                StatusCode::UNPROCESSABLE_ENTITY,
                "0x-prefixed 40-hex-digit address",
            ),
            (
                PAYOUT_ADDRESS_BAD_SIGNATURE_CODE,
                StatusCode::BAD_REQUEST,
                "current coldkey",
            ),
            (
                "chain_owner_unavailable",
                StatusCode::SERVICE_UNAVAILABLE,
                "could not read the chain owner; retry shortly",
            ),
            (
                "challenge_expired",
                StatusCode::CONFLICT,
                "challenge expired",
            ),
            (
                "coldkey_changed",
                StatusCode::CONFLICT,
                "challenge was consumed",
            ),
            (
                "hotkey_not_on_chain",
                StatusCode::CONFLICT,
                "hotkey has no owner on this network",
            ),
            (
                "no_pending_challenge",
                StatusCode::CONFLICT,
                "Request a fresh challenge",
            ),
        ];

        for (code, status, guidance) in cases {
            let body = serde_json::json!({"detail": {"code": code}});
            let rendered =
                payout_address_error("confirm payout address", status, &body.to_string())
                    .to_string();

            assert!(
                rendered.contains(&format!("{PAYOUT_ADDRESS_ERROR_CODE_PREFIX}{code}")),
                "{code}: {rendered}"
            );
            assert!(rendered.contains(guidance), "{code}: {rendered}");
        }
    }

    #[test]
    fn request_validation_detail_list_gets_a_generic_error_without_raw_body() {
        let body = serde_json::json!({
            "detail": [{"loc": ["body", "address"], "msg": "invalid raw detail"}],
        });
        let error = payout_address_error(
            "set payout address",
            StatusCode::UNPROCESSABLE_ENTITY,
            &body.to_string(),
        );
        let rendered = error.to_string();

        assert!(rendered.contains("The registry returned an unrecognised error"));
        assert!(rendered.contains("registry supplied no string error code"));
        assert!(!rendered.contains("invalid raw detail"));
    }

    #[test]
    fn payout_registry_error_code_is_control_escaped() {
        let controlled = format!("{PAYOUT_ADDRESS_BAD_SIGNATURE_CODE}\u{001b}[2J\u{202e}");
        let body = serde_json::json!({"detail": {"code": controlled}});
        let rendered = payout_address_error(
            "confirm payout address",
            StatusCode::BAD_REQUEST,
            &body.to_string(),
        )
        .to_string();

        assert!(rendered.contains("bad_signature\\u{1b}[2J\\u{202e}"));
        assert!(!rendered.contains('\u{001b}'));
        assert!(!rendered.contains('\u{202e}'));
    }

    /// The gmcli HTTP client must never follow a redirect. The streaming
    /// probe sends the worker's `x-gm-node-key` to a miner-controlled
    /// endpoint, and `reqwest` keeps custom headers across a cross-host
    /// redirect — so a 3xx from a compromised or MITM'd upstream would
    /// otherwise resend the node secret to the redirect target. The 307 is
    /// surfaced verbatim and the origin is dialled exactly once (no chase to
    /// the unroutable target the `Location` points at).
    #[tokio::test]
    async fn http_client_does_not_follow_redirects() {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(307).insert_header("location", "http://127.0.0.1:1/never"),
            )
            .expect(1)
            .mount(&server)
            .await;

        let response = build_http_client()
            .expect("build client")
            .get(server.uri())
            .header("x-gm-node-key", "node-secret")
            .send()
            .await
            .expect("the 307 is returned, not followed");

        assert_eq!(
            response.status().as_u16(),
            307,
            "the redirect is surfaced verbatim, not chased"
        );
        // `server` drops here; the `.expect(1)` verifies the origin was hit
        // exactly once — a followed redirect would dial the unroutable
        // target instead and error before this assertion.
    }

    fn logged_in(stored_api_url: Option<&str>, override_url: Option<&str>) -> Config {
        Config {
            active_network: Some("mainnet".to_owned()),
            networks: std::collections::HashMap::from([(
                "mainnet".to_owned(),
                NetworkEntry {
                    api_url: stored_api_url.map(str::to_owned),
                    tokens: Some(TokenEntry {
                        access_token: Some("stored-token".to_owned()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )]),
            api_url_override: override_url.map(str::to_owned),
            ..Default::default()
        }
    }

    #[test]
    fn credentials_go_only_to_https_or_loopback() {
        for url in [
            "https://registry.saygm.com",
            "http://127.0.0.1:8080",
            "http://localhost:9",
            "http://[::1]:9",
        ] {
            assert!(require_secure_credential_url(url).is_ok(), "{url}");
        }
        for url in [
            "http://registry.saygm.com",
            "http://10.0.0.1",
            "http://localhost.example.com",
            "ftp://registry.saygm.com",
            "registry.saygm.com",
        ] {
            assert!(require_secure_credential_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn credentials_are_bound_to_the_registry_they_were_issued_for() {
        // No stored api_url: tokens belong to the network default.
        let default = logged_in(None, None);
        ensure_credentials_may_go_to(&default, "https://registry.saygm.com").expect("default");
        ensure_credentials_may_go_to(&default, "https://REGISTRY.saygm.com:443/").expect("same");
        for foreign in [
            "https://test-registry.saygm.com",
            "https://registry.saygm.com:8443",
            "https://registry.saygm.com.evil.example",
        ] {
            let error = ensure_credentials_may_go_to(&default, foreign).expect_err(foreign);
            assert!(
                error
                    .to_string()
                    .contains(&format!("gmcli login --api-url {foreign}")),
                "{error}"
            );
        }
        // A login against another registry binds the tokens to it instead.
        let staged = logged_in(Some("https://staging.example.com"), None);
        ensure_credentials_may_go_to(&staged, "https://staging.example.com").expect("staged");
        assert!(ensure_credentials_may_go_to(&staged, "https://registry.saygm.com").is_err());
    }

    #[tokio::test]
    async fn auth_config_with_a_plain_http_token_endpoint_is_refused() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path("/auth/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code_url": "https://auth.example.com/device",
                "token_url": "http://auth.example.com/token",
                "client_id": "gm-miner-cli",
                "scopes": [],
            })))
            .mount(&server)
            .await;
        let error = super::get_auth_config(&server.uri())
            .await
            .expect_err("a cleartext token endpoint must not be used");
        assert!(format!("{error:#}").contains("must use https"), "{error:#}");
    }

    #[tokio::test]
    async fn a_foreign_override_receives_no_bearer_token() {
        let issuer = MockServer::start().await;
        let other = MockServer::start().await;
        let config = logged_in(Some(&issuer.uri()), Some(&other.uri()));
        let error = RegistryClient::new(config)
            .get("/miners/me")
            .await
            .expect_err("the override is not the issuing registry");
        assert!(
            error.to_string().contains("gmcli login --api-url"),
            "{error}"
        );
        for server in [&issuer, &other] {
            assert!(server
                .received_requests()
                .await
                .expect("recording on")
                .is_empty());
        }

        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&issuer)
            .await;
        let config = logged_in(Some(&issuer.uri()), Some(&issuer.uri()));
        RegistryClient::new(config)
            .get("/miners/me")
            .await
            .expect("an override naming the issuing registry is allowed");
    }

    #[tokio::test]
    async fn registry_capability_gate_accepts_the_model_echo_capability() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path(CAPABILITIES_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"capabilities": [UPSTREAM_MODEL_ECHO_CAPABILITY]}),
            ))
            .mount(&server)
            .await;
        let config = Config {
            active_network: Some("testnet".to_owned()),
            networks: std::collections::HashMap::from([(
                "testnet".to_owned(),
                NetworkEntry {
                    api_url: Some(server.uri()),
                    tokens: Some(TokenEntry {
                        access_token: Some("test-token".to_owned()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        RegistryClient::new(config)
            .require_capability(UPSTREAM_MODEL_ECHO_CAPABILITY)
            .await
            .expect("capability is advertised");
    }

    #[tokio::test]
    async fn registry_capability_gate_rejects_404_and_missing_field() {
        for body in [
            (
                404,
                serde_json::json!({"capabilities": [UPSTREAM_MODEL_ECHO_CAPABILITY]}),
            ),
            (200, serde_json::json!({"healthy": true})),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(wiremock::matchers::path(CAPABILITIES_PATH))
                .respond_with(ResponseTemplate::new(body.0).set_body_json(body.1))
                .mount(&server)
                .await;
            let config = Config {
                active_network: Some("testnet".to_owned()),
                networks: std::collections::HashMap::from([(
                    "testnet".to_owned(),
                    NetworkEntry {
                        api_url: Some(server.uri()),
                        tokens: Some(TokenEntry {
                            access_token: Some("test-token".to_owned()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            };
            let error = RegistryClient::new(config)
                .require_capability(UPSTREAM_MODEL_ECHO_CAPABILITY)
                .await
                .expect_err("missing capability must be a hard fence");
            assert!(error.to_string().contains("does not advertise capability"));
        }
    }

    #[tokio::test]
    async fn registry_capability_gate_rejects_mixed_type_lists() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path(CAPABILITIES_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "capabilities": [UPSTREAM_MODEL_ECHO_CAPABILITY, 7]
            })))
            .mount(&server)
            .await;
        let config = Config {
            active_network: Some("testnet".to_owned()),
            networks: std::collections::HashMap::from([(
                "testnet".to_owned(),
                NetworkEntry {
                    api_url: Some(server.uri()),
                    tokens: Some(TokenEntry {
                        access_token: Some("test-token".to_owned()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let error = RegistryClient::new(config)
            .require_capability(UPSTREAM_MODEL_ECHO_CAPABILITY)
            .await
            .expect_err("a mixed capability list must be a hard fence");
        assert!(error.to_string().contains("malformed"), "{error:#}");
    }

    /// Starts a bare HTTPS listener on `127.0.0.1` presenting a freshly
    /// minted, self-signed certificate — standing in for the miner CVM's
    /// dstack-minted RA-TLS cert (self-signed, not CA-issued; see
    /// `attestd::ratls`'s module doc). Serves exactly one request with a
    /// minimal 200 response, then the accept task exits.
    async fn spawn_self_signed_https_server() -> SocketAddr {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(["127.0.0.1".to_owned()])
                .expect("generate self-signed cert");
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivatePkcs8KeyDer::from(signing_key.serialize_der());

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("select tls protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())
            .expect("build tls server config");
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("read bound local addr");

        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut tls) = acceptor.accept(stream).await else {
                return;
            };
            let mut buf = [0_u8; 1024];
            let _ = tls.read(&mut buf).await;
            let body = b"ok";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(response.as_bytes()).await;
            let _ = tls.write_all(body).await;
            let _ = tls.shutdown().await;
        });

        addr
    }

    /// The regression this whole fix is for: `run_provider_probe` posts to
    /// the miner CVM's `-8080s` RA-TLS passthrough endpoint, whose
    /// certificate is self-signed and dstack-minted, not CA-issued. Proves
    /// two things against the same self-signed server: the dedicated probe
    /// client connects successfully...
    #[tokio::test]
    async fn data_plane_probe_client_accepts_the_cvms_self_signed_cert() {
        let addr = spawn_self_signed_https_server().await;
        let url = format!("https://127.0.0.1:{}/", addr.port());

        let response = build_data_plane_probe_client()
            .expect("build probe client")
            .get(&url)
            .send()
            .await;

        assert!(
            response.is_ok(),
            "the data-plane probe client must accept a self-signed cert: {response:?}"
        );
    }

    /// ...while the plain client — what `check-streaming` used before this
    /// fix — fails with a certificate-verification error against the exact
    /// same server. This is the assertion that proves the bug was real and
    /// that the dedicated probe client is the fix, not an unrelated change.
    #[tokio::test]
    async fn plain_http_client_rejects_the_same_self_signed_cert() {
        let addr = spawn_self_signed_https_server().await;
        let url = format!("https://127.0.0.1:{}/", addr.port());

        let err = build_http_client()
            .expect("build plain client")
            .get(&url)
            .send()
            .await
            .expect_err("the plain client must reject an unverifiable self-signed cert");

        assert!(
            err.is_connect(),
            "expected a connect/TLS-verification error, got: {err}"
        );
    }
}
