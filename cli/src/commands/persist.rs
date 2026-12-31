//! Config + token persistence helpers and the `login` command.
//!
//! Every persist path re-loads under [`config::with_config_lock`] before
//! writing so a concurrent `deploy` (which lands three worker records over
//! several minutes — the widest race window in the CLI) is never clobbered.

use anyhow::{Context as _, Result};

use gm_miner_cli::{
    auth,
    client::{ensure_credentials_may_go_to, get_auth_config, require_secure_credential_url},
    config::{self, Config, WorkerRecord},
    network::Network,
};

/// Load config and resolve the active network.
///
/// `explicit_network` is the network the user named this run (`--network` /
/// `--testnet`), or `None` to use the sticky stored selection. An explicit
/// choice is persisted so later commands target it without retyping the flag;
/// the previous default-to-mainnet-every-run behaviour was the audit's biggest
/// day-2 footgun.
///
/// `--api-url` is *not* sticky: it is applied to the in-memory config for this
/// run only (falling back to `GM_REGISTRY_URL`) and never written back here.
pub(crate) fn load_config(
    explicit_network: Option<Network>,
    api_url_override: Option<String>,
) -> Result<Config> {
    let mut cfg = config::load().context("load config")?;

    if let Some(network) = explicit_network {
        // Persist the explicit choice so it sticks across later commands. An
        // empty stored value (or a different prior selection) is overwritten.
        let changed = cfg.resolved_network() != network || cfg.active_network.is_none();
        cfg.set_network(network);
        if changed {
            persist_active_network(network).context("persist selected network")?;
        }
    }

    // Explicit --api-url flag wins; fall back to GM_REGISTRY_URL for a
    // this-run-only override. Stored in `api_url_override` (which `save` never
    // serializes), so a token refresh mid-run can't persist the throwaway URL
    // as the sticky per-network `api_url`.
    cfg.api_url_override = api_url_override.or_else(|| std::env::var("GM_REGISTRY_URL").ok());

    Ok(cfg)
}

/// Ensure the active network's access token is usable, refreshing it silently
/// if it has expired (or is within the expiry margin).
///
/// Refreshes a known expired or near-expiry token. Missing tokens or expiry
/// metadata retain the existing registry/preflight checks. The sequence is:
///   1. Token still valid → return `cfg` untouched (no network call).
///   2. Token expired but a `refresh_token` is stored → POST the
///      `refresh_token` grant. On success the new tokens are persisted and
///      returned. The auth-gateway rotates the refresh token, so a rotated
///      value in the response replaces the stored one.
///   3. No refresh token, or the refresh was rejected (revoked / expired /
///      grant not permitted) → fall back to the full device-code flow.
///
/// The auth-gateway mints `exp` at the next subnet epoch boundary rather
/// than a flat TTL, so a refresh grant taken in the closing seconds of an
/// epoch comes back still inside [`config::TOKEN_EXPIRY_MARGIN_SECS`] — the
/// issuer cannot mint a token past the boundary it hasn't crossed yet.
/// Retrying step 2 immediately would land the same result. Instead, once,
/// this waits for the reported expiry plus a five-second cushion and refreshes
/// again. One wait is capped at 305 seconds. A short-tempo issuer or inaccurate
/// expiry estimate can still leave the second token inside the margin; return
/// an actionable error in that case rather than repeat login indefinitely.
/// The refresh path never opens a browser; the device fallback can. Both are
/// refused when a this-run-only override names a registry other than the one
/// the stored tokens were issued for ([`ensure_credentials_may_go_to`]).
///
/// # Errors
/// Returns an error if `/auth/config` cannot be fetched, the device-flow
/// fallback fails, the refreshed config cannot be saved, or the token still
/// fails the expiry margin after the bounded retry.
pub(crate) async fn ensure_fresh_token(cfg: Config) -> Result<Config> {
    ensure_fresh_token_with(
        cfg,
        async |cfg| obtain_fresh_token(cfg, true).await,
        tokio::time::sleep,
    )
    .await
}

// Injectable token acquisition and timer let tests exercise persistence and
// retry control without wall-clock deadlines or a browser.
async fn ensure_fresh_token_with<F, W, Fut>(
    mut cfg: Config,
    mut obtain: F,
    mut wait: W,
) -> Result<Config>
where
    F: AsyncFnMut(&Config) -> Result<auth::TokenResponse>,
    W: FnMut(std::time::Duration) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    // Keep retries bounded even if the issuer never supplies a sufficient TTL.
    const MAX_ATTEMPTS: u32 = 2;

    for attempt in 0..MAX_ATTEMPTS {
        let needs_refresh = cfg
            .active_tokens()
            .is_some_and(config::TokenEntry::is_expired_or_near);
        if !needs_refresh {
            return Ok(cfg);
        }
        // An override for another registry gets no credentials: refuse before
        // the refresh token (or a device login) goes anywhere.
        ensure_credentials_may_go_to(&cfg, &cfg.api_url())?;

        let token = obtain(&cfg).await?;

        // A refresh response may omit `refresh_token` when the auth-gateway
        // chooses not to rotate it — keep the previously stored value so the
        // next refresh still has something to present.
        let previous_refresh = cfg.active_tokens().and_then(|t| t.refresh_token.clone());
        let entry = token.to_entry_keeping(previous_refresh);
        let network = cfg.active_network().to_owned();
        let issuer = issuing_api_url(&cfg, &network);
        cfg.active_entry_mut().tokens = Some(entry.clone());
        persist_active_tokens(&network, issuer.as_deref(), entry)
            .context("save refreshed token")?;

        let still_near_boundary = cfg
            .active_tokens()
            .is_some_and(config::TokenEntry::is_expired_or_near);
        if !still_near_boundary {
            return Ok(cfg);
        }
        anyhow::ensure!(
            attempt + 1 < MAX_ATTEMPTS,
            "access token still expires within {}s after waiting and refreshing again — \
             check the issuer's token lifetime/subnet tempo and the local clock; \
             retry once the issuer can provide a longer-lived token",
            config::TOKEN_EXPIRY_MARGIN_SECS
        );

        let wait_secs = cfg
            .active_tokens()
            .and_then(config::TokenEntry::seconds_until_expiry)
            .unwrap_or(0)
            // Explicitly bound the wait even if the wall clock moves backwards
            // between the margin check and reading the remaining lifetime.
            .clamp(0, config::TOKEN_EXPIRY_MARGIN_SECS)
            .saturating_add(5);
        eprintln!(
            "Refreshed access token is still near expiry (possibly an epoch boundary) \
             — waiting {wait_secs}s before one more refresh."
        );
        let wait_secs = u64::try_from(wait_secs).unwrap_or(0);
        wait(std::time::Duration::from_secs(wait_secs)).await;
    }

    Ok(cfg)
}

/// Persist a refreshed token onto `network`'s entry under the config lock,
/// re-loading from disk so a token refresh can't clobber a worker record a
/// concurrent `deploy` wrote since this command's config was first loaded. Only
/// that network's `tokens` field is touched — `active_network` is left as it is
/// on disk, so a concurrent `--network` selection survives the refresh.
///
/// `issuer` is the stored `api_url` the refreshed tokens came from. A
/// concurrent `gmcli login --api-url` may have bound the network to another
/// registry meanwhile; saving then would pair these tokens with that
/// registry's URL, so the save is refused instead.
fn persist_active_tokens(
    network: &str,
    issuer: Option<&str>,
    tokens: config::TokenEntry,
) -> Result<()> {
    config::with_config_lock(|| {
        let mut on_disk = config::load().context("load gmcli config")?;
        let entry = on_disk.networks.entry(network.to_owned()).or_default();
        anyhow::ensure!(
            entry.api_url.as_deref() == issuer,
            "a concurrent `gmcli login` switched the {network} registry while this command \
             refreshed its token; the refreshed token was not saved. Re-run the command."
        );
        entry.tokens = Some(tokens);
        config::save(&on_disk)
    })
}

/// The stored `api_url` `network`'s tokens were issued through, as `cfg`
/// loaded it — what [`persist_active_tokens`] checks the disk against.
fn issuing_api_url(cfg: &Config, network: &str) -> Option<String> {
    cfg.networks.get(network).and_then(|n| n.api_url.clone())
}

/// Persist the sticky active-network selection under the config lock: re-load
/// from disk and write only `active_network`, leaving every network's tokens,
/// workers, and keys as they are on disk.
fn persist_active_network(network: Network) -> Result<()> {
    config::with_config_lock(|| {
        let mut on_disk = config::load().context("load gmcli config")?;
        on_disk.set_network(network);
        config::save(&on_disk)
    })
}

/// Persist a successful `login` under the config lock: re-load from disk and
/// write only `network`'s `api_url` + `tokens`, plus the sticky `active_network`
/// (login is the user's explicit network selection). Re-loading means the slow
/// device-code flow can't clobber a worker record a concurrent `deploy` wrote.
fn persist_login(network: &str, api_url: String, tokens: config::TokenEntry) -> Result<()> {
    config::with_config_lock(|| {
        let mut on_disk = config::load().context("load gmcli config")?;
        let entry = on_disk.networks.entry(network.to_owned()).or_default();
        entry.api_url = Some(api_url);
        entry.tokens = Some(tokens);
        on_disk.active_network = Some(network.to_owned());
        config::save(&on_disk)
    })
}

/// Persist a `register-hotkey` result under the config lock: re-load and write
/// only `network`'s `registered_hotkey`, so concurrent worker/token writes
/// survive.
pub(crate) fn persist_registered_hotkey(network: &str, record: config::HotkeyRecord) -> Result<()> {
    config::with_config_lock(|| {
        let mut on_disk = config::load().context("load gmcli config")?;
        on_disk
            .networks
            .entry(network.to_owned())
            .or_default()
            .set_registered_hotkey(record);
        config::save(&on_disk)
    })
}

/// Non-interactively refresh the active token if it is expired and a
/// `refresh_token` is stored. Never opens a browser or runs the device-code
/// flow — a diagnostic like `doctor` must report state, not mutate auth by
/// launching an interactive login.
///
/// Returns the (possibly refreshed) config. Any failure — no refresh token,
/// a rejected refresh, an unreachable auth-gateway — leaves the config
/// untouched and returns it as-is, so the caller's checks report the real
/// logged-out/expired state.
pub(crate) async fn try_refresh_token(mut cfg: Config) -> Config {
    let needs_refresh = cfg
        .active_tokens()
        .is_some_and(config::TokenEntry::is_expired_or_near);
    if !needs_refresh {
        return cfg;
    }
    let Some(refresh) = cfg.active_tokens().and_then(|t| t.refresh_token.clone()) else {
        return cfg;
    };

    if ensure_credentials_may_go_to(&cfg, &cfg.api_url()).is_err() {
        return cfg;
    }
    let Ok(auth_cfg) = get_auth_config(&cfg.credential_registry_url()).await else {
        return cfg;
    };
    let Ok(auth::RefreshOutcome::Refreshed(token)) =
        auth::refresh_token(&auth_cfg.token_url, &auth_cfg.client_id, &refresh).await
    else {
        return cfg;
    };

    let previous_refresh = cfg.active_tokens().and_then(|t| t.refresh_token.clone());
    let entry = token.to_entry_keeping(previous_refresh);
    let network = cfg.active_network().to_owned();
    let issuer = issuing_api_url(&cfg, &network);
    cfg.active_entry_mut().tokens = Some(entry.clone());
    if let Err(e) = persist_active_tokens(&network, issuer.as_deref(), entry) {
        tracing::warn!("failed to persist refreshed tokens: {e}");
    }
    cfg
}

/// Obtain a fresh access token: try the stored `refresh_token` first, fall
/// back to the device-code flow when there is none or it is rejected.
///
/// Both go through the registry the stored tokens were issued for
/// ([`Config::credential_registry_url`]), never a this-run-only override: the
/// refresh token is presented only to that registry's own token endpoint.
///
/// Split out of [`ensure_fresh_token`] so the refresh-vs-device decision is a
/// single linear function with no config mutation.
async fn obtain_fresh_token(cfg: &Config, open_browser: bool) -> Result<auth::TokenResponse> {
    let api_url = cfg.credential_registry_url();
    let auth_cfg = get_auth_config(&api_url)
        .await
        .with_context(|| format!("fetch auth config from {api_url}/auth/config"))?;
    let stored_refresh = cfg.active_tokens().and_then(|t| t.refresh_token.clone());

    let Some(refresh) = stored_refresh else {
        eprintln!("Access token expired — re-authenticating.");
        return device_login_from(&auth_cfg, open_browser).await;
    };

    match auth::refresh_token(&auth_cfg.token_url, &auth_cfg.client_id, &refresh).await? {
        auth::RefreshOutcome::Refreshed(token) => {
            eprintln!("Access token refreshed.");
            Ok(token)
        }
        auth::RefreshOutcome::Rejected => {
            eprintln!("Stored credentials have expired — re-authenticating.");
            device_login_from(&auth_cfg, open_browser).await
        }
    }
}

/// Run the device-code flow using endpoints from an already-fetched
/// [`AuthConfig`]. Shared by `cmd_login` and the [`ensure_fresh_token`]
/// fallback so neither re-fetches `/auth/config`.
///
/// [`AuthConfig`]: gm_miner_cli::client::AuthConfig
async fn device_login_from(
    auth_cfg: &gm_miner_cli::client::AuthConfig,
    open_browser: bool,
) -> Result<auth::TokenResponse> {
    auth::device_login(
        &auth_cfg.device_code_url,
        &auth_cfg.token_url,
        &auth_cfg.client_id,
        &auth_cfg.scopes,
        open_browser,
    )
    .await
}

pub(crate) async fn cmd_login(
    explicit_network: Option<Network>,
    api_url_override: Option<String>,
    open_browser: bool,
) -> Result<()> {
    // `config::load()` already returns Config::default() when the file
    // is absent (first-time login). A failure here means the file
    // exists but is unreadable or invalid JSON — surfacing that as a
    // hard error matches the other commands' behaviour and prevents
    // a normal re-login from silently wiping an operator's existing
    // mainnet/testnet tokens.
    let mut cfg = config::load().context("load gmcli config")?;

    // An explicit --network/--testnet selects (and sticks) the network this
    // login targets; otherwise the stored sticky selection is kept so a
    // re-login doesn't silently switch networks.
    if let Some(network) = explicit_network {
        cfg.set_network(network);
    }

    let api_url = api_url_override.unwrap_or_else(|| cfg.api_url());
    // The tokens this login stores will be sent to `api_url` from now on.
    require_secure_credential_url(&api_url)?;

    // Fetch OAuth endpoints and client identity from the registry. Nothing
    // auth-related is baked into the binary — it all comes from the registry
    // at login time.
    let auth_cfg = get_auth_config(&api_url)
        .await
        .with_context(|| format!("fetch auth config from {api_url}/auth/config"))?;

    let token = device_login_from(&auth_cfg, open_browser).await?;

    let network = cfg.active_network().to_owned();
    persist_login(&network, api_url, token.to_entry()).context("save config")?;

    println!("Login successful ({} network).", cfg.resolved_network());
    println!("Credentials saved to {}", config::config_path().display());
    println!(
        "\nNext: gmcli set-api-keys --anthropic <key>  (and/or --openai / --google / --chutes / --zai / --moonshot / --deepinfra / --kubetee / --engy / --moonmath)"
    );
    Ok(())
}

/// Upsert `record` into the active network's workers and save the config.
///
/// The load → mutate → save runs under [`config::with_config_lock`] so a
/// concurrent `gmcli` command can't read the old config, mutate its own copy,
/// and clobber this write — `deploy` lands three worker records over several
/// minutes, the widest race window in the CLI.
pub(crate) fn persist_worker_record(network: &str, record: WorkerRecord) -> Result<()> {
    config::with_config_lock(|| {
        let mut cfg = config::load().context("load gmcli config")?;
        cfg.active_network = Some(network.to_owned());
        let entry = cfg.active_entry_mut();
        #[cfg(hippius_preview)]
        for id in [&record.app_name, &record.app_id, &record.worker_id] {
            entry.check_phala_handle(id)?;
        }
        entry.upsert_worker(record);
        config::save(&cfg).context("persist worker record to gmcli config")
    })
}

/// Persist a fresh terms acceptance to the local config under the config lock,
/// stamping the current version and an RFC 3339 timestamp.
pub(crate) fn persist_accepted_terms() -> Result<()> {
    config::with_config_lock(|| {
        let mut cfg = config::load().context("load gmcli config")?;
        cfg.accepted_terms = Some(config::AcceptedTerms {
            version: gm_miner_cli::terms::CURRENT_TERMS_VERSION.to_owned(),
            timestamp: chrono::Utc::now().to_rfc3339(),
        });
        config::save(&cfg).context("persist terms acceptance to gmcli config")
    })
}

/// Drop a provisional worker record (a deploy that never registered) from the
/// local config. No registry DELETE: nothing was ever registered. Returns the
/// removed record, or `None` when nothing matched `id`.
pub(crate) fn remove_provisional_worker(network: &str, id: &str) -> Result<Option<WorkerRecord>> {
    config::with_config_lock(|| {
        let mut cfg = config::load().context("load gmcli config")?;
        cfg.active_network = Some(network.to_owned());
        let removed = cfg.active_entry_mut().remove_provisional_worker(id);
        config::save(&cfg).context("persist worker removal to gmcli config")?;
        Ok(removed)
    })
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test fixtures panic when their declared setup is unexpectedly invalid"
)]
mod tests {
    use super::*;
    use crate::test_support::ConfigDirGuard;
    use gm_miner_cli::config::{NetworkEntry, TokenEntry};
    use std::collections::HashMap;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn config_with_near_expiry(api_url: &str, expires_in_secs: i64) -> Config {
        let mut networks = HashMap::new();
        networks.insert(
            "testnet".to_owned(),
            NetworkEntry {
                api_url: Some(api_url.to_owned()),
                tokens: Some(TokenEntry {
                    access_token: Some("stale-access".to_owned()),
                    token_expires_at: Some(
                        (chrono::Utc::now() + chrono::Duration::seconds(expires_in_secs))
                            .to_rfc3339(),
                    ),
                    refresh_token: Some("stored-refresh".to_owned()),
                }),
                ..Default::default()
            },
        );
        Config {
            networks,
            active_network: Some("testnet".to_owned()),
            ..Default::default()
        }
    }

    async fn mount_auth_config(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/auth/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code_url": format!("{}/device/code", server.uri()),
                "token_url": format!("{}/token", server.uri()),
                "client_id": "gm-miner-cli",
                "scopes": ["subnet:482:miner"],
            })))
            .mount(server)
            .await;
    }

    /// The auth-gateway mints `exp` at the next subnet epoch boundary, so a
    /// refresh taken near the end of an epoch can come back still inside the
    /// margin. `ensure_fresh_token` must wait out that boundary and refresh
    /// again rather than handing back a token `preflight_auth` will reject —
    /// the regression this guards is `ensure_fresh_token` returning after a
    /// single refresh even when the result is still unusable.
    #[tokio::test]
    async fn epoch_boundary_refresh_waits_and_retries_once() {
        let _guard = ConfigDirGuard::new();
        let server = MockServer::start().await;
        mount_auth_config(&server).await;

        // First refresh: still inside the margin (epoch boundary 2s away).
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("refresh_token=stored-refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "boundary-access",
                "refresh_token": "boundary-refresh",
                "token_type": "Bearer",
                "expires_in": 2,
            })))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;

        // Second refresh, after the wait: a fresh epoch, comfortably clear
        // of the margin.
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("refresh_token=boundary-refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fresh-epoch-access",
                "refresh_token": "fresh-epoch-refresh",
                "token_type": "Bearer",
                "expires_in": 3600,
            })))
            .expect(1)
            .mount(&server)
            .await;

        let cfg = config_with_near_expiry(&server.uri(), 2);
        config::save(&cfg).expect("seed active network");
        let mut waits = Vec::new();
        let cfg = ensure_fresh_token_with(
            cfg,
            async |cfg| obtain_fresh_token(cfg, false).await,
            |duration| {
                waits.push(duration);
                std::future::ready(())
            },
        )
        .await
        .expect("ensure_fresh_token must wait out the boundary and succeed");
        assert_eq!(waits.len(), 1);
        assert!((5..=7).contains(&waits[0].as_secs()));
        assert_eq!(
            config::load()
                .expect("saved config")
                .active_tokens()
                .expect("tokens")
                .refresh_token
                .as_deref(),
            Some("fresh-epoch-refresh")
        );

        let token = cfg.active_tokens().expect("token entry");
        assert_eq!(token.access_token.as_deref(), Some("fresh-epoch-access"));
        assert!(
            !token.is_expired_or_near(),
            "the returned token must clear the deploy margin"
        );
    }

    /// A token that is comfortably fresh on the first refresh must not
    /// trigger any wait — `ensure_fresh_token` returns after one round trip.
    #[tokio::test]
    async fn fresh_refresh_does_not_wait() {
        let _guard = ConfigDirGuard::new();
        let server = MockServer::start().await;
        mount_auth_config(&server).await;

        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fresh-access",
                "refresh_token": "fresh-refresh",
                "token_type": "Bearer",
                "expires_in": 3600,
            })))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;

        let cfg = config_with_near_expiry(&server.uri(), 60);
        config::save(&cfg).expect("seed stored credentials");
        let mut waits = Vec::new();
        let cfg = ensure_fresh_token_with(
            cfg,
            async |cfg| obtain_fresh_token(cfg, false).await,
            |duration| {
                waits.push(duration);
                std::future::ready(())
            },
        )
        .await
        .expect("ensure_fresh_token must succeed");
        assert!(waits.is_empty(), "a single fresh refresh must not wait");

        let token = cfg.active_tokens().expect("token entry");
        assert_eq!(token.access_token.as_deref(), Some("fresh-access"));
    }

    /// Stored tokens belong to the registry they were issued through. An
    /// override naming any other origin must be refused before a refresh token
    /// (or a device login) goes anywhere: neither registry sees a request and
    /// the stored credentials stay exactly as they were.
    #[tokio::test]
    async fn override_for_another_registry_refuses_before_any_refresh() {
        let _guard = ConfigDirGuard::new();
        let issuer = MockServer::start().await;
        let other = MockServer::start().await;
        mount_auth_config(&issuer).await;
        mount_auth_config(&other).await;
        let mut cfg = config_with_near_expiry(&issuer.uri(), 60);
        config::save(&cfg).expect("seed stored credentials");
        let before = std::fs::read(config::config_path()).expect("read seeded config");
        cfg.api_url_override = Some(other.uri());

        let error = ensure_fresh_token(cfg)
            .await
            .expect_err("a foreign override must not be refreshed against");
        let message = error.to_string();
        assert!(
            message.contains(&format!("gmcli login --api-url {}", other.uri())),
            "{message}"
        );
        for server in [&issuer, &other] {
            let requests = server.received_requests().await.expect("recording on");
            assert!(requests.is_empty(), "unexpected requests: {requests:?}");
        }
        assert_eq!(
            std::fs::read(config::config_path()).expect("read config"),
            before,
            "a refused refresh must not touch stored credentials"
        );
    }

    /// The refresh goes to the issuing registry's own `/auth/config` (and the
    /// token endpoint it names), never to a URL built from the override — here
    /// a same-origin override with a path the issuer does not serve.
    #[tokio::test]
    async fn refresh_uses_the_issuing_registry_not_the_override_url() {
        let _guard = ConfigDirGuard::new();
        let issuer = MockServer::start().await;
        mount_auth_config(&issuer).await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("refresh_token=stored-refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fresh-access", "refresh_token": "fresh-refresh",
                "token_type": "Bearer", "expires_in": 3600,
            })))
            .expect(1)
            .mount(&issuer)
            .await;
        let mut cfg = config_with_near_expiry(&issuer.uri(), 60);
        config::save(&cfg).expect("seed stored credentials");
        cfg.api_url_override = Some(format!("{}/elsewhere", issuer.uri()));

        let cfg = ensure_fresh_token(cfg).await.expect("refresh via issuer");
        assert_eq!(
            cfg.active_tokens().expect("tokens").access_token.as_deref(),
            Some("fresh-access")
        );
        let paths: Vec<String> = issuer
            .received_requests()
            .await
            .expect("recording on")
            .iter()
            .map(|request| request.url.path().to_owned())
            .collect();
        assert_eq!(paths, ["/auth/config", "/token"]);
    }

    /// `doctor`'s non-interactive refresh obeys the same binding: a foreign
    /// override leaves the expired token as it is and contacts nobody.
    #[tokio::test]
    async fn doctor_refresh_skips_a_foreign_override() {
        let _guard = ConfigDirGuard::new();
        let issuer = MockServer::start().await;
        let other = MockServer::start().await;
        mount_auth_config(&issuer).await;
        mount_auth_config(&other).await;
        let mut cfg = config_with_near_expiry(&issuer.uri(), 60);
        cfg.api_url_override = Some(other.uri());

        let cfg = try_refresh_token(cfg).await;
        assert_eq!(
            cfg.active_tokens().expect("tokens").access_token.as_deref(),
            Some("stale-access")
        );
        for server in [&issuer, &other] {
            let requests = server.received_requests().await.expect("recording on");
            assert!(requests.is_empty(), "unexpected requests: {requests:?}");
        }
    }

    /// A `login --api-url` that lands while a refresh is in flight rebinds
    /// the network to another registry; the refreshed token from the old
    /// registry must not be saved next to the new registry's URL.
    #[tokio::test]
    async fn refresh_does_not_overwrite_a_concurrent_login_to_another_registry() {
        let _guard = ConfigDirGuard::new();
        let cfg = config_with_near_expiry("https://issuer.invalid", 60);
        config::save(&cfg).expect("seed stored credentials");
        let mut relogged = cfg.clone();
        relogged.active_entry_mut().api_url = Some("https://other.invalid".to_owned());
        relogged
            .active_entry_mut()
            .tokens
            .as_mut()
            .expect("tokens")
            .access_token = Some("other-access".to_owned());

        let error = ensure_fresh_token_with(
            cfg,
            async |_| {
                config::save(&relogged).expect("concurrent login");
                Ok(auth::TokenResponse {
                    access_token: "issuer-access".to_owned(),
                    refresh_token: None,
                    expires_in: Some(3600),
                    token_type: None,
                })
            },
            |_| std::future::ready(()),
        )
        .await
        .expect_err("the refreshed token must not be paired with another registry");
        assert!(
            format!("{error:#}").contains("concurrent `gmcli login`"),
            "{error:#}"
        );
        let disk = config::load().expect("saved config");
        assert_eq!(disk.api_url(), "https://other.invalid");
        assert_eq!(
            disk.active_tokens()
                .expect("tokens")
                .access_token
                .as_deref(),
            Some("other-access")
        );
    }

    #[tokio::test]
    async fn login_refuses_a_plain_http_registry() {
        let _guard = ConfigDirGuard::new();
        let error = cmd_login(None, Some("http://registry.example.com".to_owned()), false)
            .await
            .expect_err("tokens must not be issued for a cleartext registry");
        assert!(error.to_string().contains("must use https"), "{error}");
        assert!(!config::config_path().exists(), "nothing is persisted");
    }

    #[tokio::test]
    async fn short_lived_issuer_fails_after_one_wait() {
        let _guard = ConfigDirGuard::new();
        let cfg = config_with_near_expiry("https://unused.invalid", 60);
        config::save(&cfg).expect("seed active network");
        let mut attempts = 0;
        let mut waits = 0;
        let result = ensure_fresh_token_with(
            cfg,
            async |_| {
                attempts += 1;
                Ok(auth::TokenResponse {
                    access_token: "short-access".to_owned(),
                    refresh_token: Some("rotation".to_owned()),
                    expires_in: Some(2),
                    token_type: Some("Bearer".to_owned()),
                })
            },
            |_| {
                waits += 1;
                std::future::ready(())
            },
        )
        .await;
        assert_eq!((attempts, waits), (2, 1));
        let error = result.expect_err("must not claim a near-expiry token is fresh");
        assert!(error.to_string().contains("300s"), "{error}");
        assert!(error.to_string().contains("issuer"), "{error}");
        assert_eq!(
            config::load()
                .expect("saved rotation")
                .active_tokens()
                .expect("tokens")
                .refresh_token
                .as_deref(),
            Some("rotation")
        );
    }

    #[tokio::test]
    async fn boundary_retry_preserves_rotation_and_concurrent_config_changes() {
        let _guard = ConfigDirGuard::new();
        for rotate_again in [false, true] {
            let cfg = config_with_near_expiry("https://stored.invalid", 60);
            config::save(&cfg).expect("seed config");
            let mut attempts = 0;
            let mut waits = Vec::new();
            let cfg = ensure_fresh_token_with(
                cfg,
                async |cfg| {
                    attempts += 1;
                    let previous = if attempts == 1 {
                        "stored-refresh"
                    } else {
                        "boundary-refresh"
                    };
                    assert_eq!(
                        cfg.active_tokens()
                            .expect("tokens")
                            .refresh_token
                            .as_deref(),
                        Some(previous)
                    );
                    Ok(auth::TokenResponse {
                        access_token: if attempts == 1 {
                            "boundary-access"
                        } else {
                            "fresh-access"
                        }
                        .to_owned(),
                        refresh_token: if attempts == 1 {
                            Some("boundary-refresh".to_owned())
                        } else if rotate_again {
                            Some("fresh-refresh".to_owned())
                        } else {
                            None
                        },
                        expires_in: Some(if attempts == 1 { 2 } else { 3600 }),
                        token_type: None,
                    })
                },
                |duration| {
                    waits.push(duration);
                    let mut disk = config::load().expect("read first persisted rotation");
                    assert_eq!(
                        disk.active_tokens()
                            .expect("tokens")
                            .refresh_token
                            .as_deref(),
                        Some("boundary-refresh")
                    );
                    disk.phala_api_key = Some("concurrent-change".to_owned());
                    config::save(&disk).expect("simulate concurrent change during wait");
                    std::future::ready(())
                },
            )
            .await
            .expect("fresh after boundary");
            assert_eq!(attempts, 2);
            assert_eq!(waits.len(), 1);
            assert!((5..=7).contains(&waits[0].as_secs()));
            assert!(!cfg.active_tokens().expect("tokens").is_expired_or_near());
            let disk = config::load().expect("saved config");
            assert_eq!(disk.phala_api_key.as_deref(), Some("concurrent-change"));
            let token = disk.active_tokens().expect("saved tokens");
            assert_eq!(
                token.refresh_token.as_deref(),
                Some(if rotate_again {
                    "fresh-refresh"
                } else {
                    "boundary-refresh"
                })
            );
            assert_eq!(token.access_token.as_deref(), Some("fresh-access"));
            assert_eq!(disk.api_url(), "https://stored.invalid");
        }
    }

    #[tokio::test]
    async fn a_fresh_first_response_requests_no_boundary_wait() {
        let _guard = ConfigDirGuard::new();
        let mut attempts = 0;
        let mut waits = 0;
        let cfg = config_with_near_expiry("https://unused.invalid", 60);
        config::save(&cfg).expect("seed stored credentials");
        let cfg = ensure_fresh_token_with(
            cfg,
            async |_| {
                attempts += 1;
                Ok(auth::TokenResponse {
                    access_token: "fresh-access".to_owned(),
                    refresh_token: None,
                    expires_in: Some(3600),
                    token_type: None,
                })
            },
            |_| {
                waits += 1;
                std::future::ready(())
            },
        )
        .await
        .expect("fresh after one request");
        assert_eq!((attempts, waits), (1, 0));
        assert_eq!(
            cfg.active_tokens()
                .expect("tokens")
                .refresh_token
                .as_deref(),
            Some("stored-refresh")
        );
    }
}
