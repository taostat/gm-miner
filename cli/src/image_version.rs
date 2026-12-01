//! `gmcli publish-image-version` computes release measurements from source and
//! publishes one row for each non-expiring KMS root on the selected network.
//!
//! Each compose hash includes the rendered Docker Compose file, pre-launch
//! script, declared environment names, and the selected root's CA public key.
//! The OS image hash is the pinned measurement for `dstack-0.6.5`. See
//! [`crate::compose_hash`] for the normalized manifest v3 serialization.

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::bedrock_bindings::BEDROCK_MANTLE_IMAGE_FEATURE;
use crate::compose_hash::app_compose_hash;
use crate::deploy::normalize_hash;
use crate::network::Network;

/// The registry admin route the measured version is published to.
pub const ADMIN_IMAGE_VERSIONS_PATH: &str = "/admin/image-versions";

/// The header the registry admin endpoints authenticate with.
pub const REGISTRY_ADMIN_KEY_HEADER: &str = "X-API-Key";

/// Body for `POST /admin/image-versions`.
///
/// Mirrors the registry's `AdminImageVersionRequest`: `compose_hash` and
/// `os_image_hash` are required and must be bare lowercase 64-hex;
/// `app_compose` is the exact JSON string `compose_hash` is the SHA-256 of,
/// which the registry re-hashes and inspects before approving a new version;
/// everything else is optional metadata. `status` defaults to `supported`
/// server-side, so it is omitted here. `image_ref` must be digest-pinned
/// (`<repo>@sha256:<64-hex>`) to satisfy the registry's pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdminImageVersionRequest {
    pub compose_hash: String,
    pub os_image_hash: String,
    pub app_compose: String,
    /// Capabilities of the image being published, stamped as a
    /// compile-time constant of THIS release: a build without slot
    /// support cannot claim it. The registry keys worker slot-capability
    /// off this whitelist row (docs/contracts/upstream-key-slots.md in
    /// the gm repo, "Slot capability" section).
    pub features: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
}

/// Features this release's image supports. Stamped verbatim onto every
/// published whitelist row. These are registry features, unrelated to the
/// `app_compose` `features` that [`crate::compose_hash`] measures.
pub const IMAGE_FEATURES: [&str; 9] = [
    "upstream-key-slots",
    "upstream-model-hop",
    BEDROCK_MANTLE_IMAGE_FEATURE,
    "deepinfra-native-images",
    "chutes-verified-chat",
    "kubetee-attested-chat",
    "kubetee-no-retry-images",
    "video-jobs-v1",
    "engy-video-v2",
];

/// The git provenance stamped onto a published version.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitProvenance {
    /// The release tag (e.g. `v0.1.2`), recorded in `git_tag` and the notes.
    pub tag: Option<String>,
    /// The release commit SHA (40-hex), recorded in `git_commit` and the notes.
    pub commit: Option<String>,
    /// The `owner/repo` slug, recorded in `git_repo`.
    pub repo: Option<String>,
}

/// Build the admin request body for a rendered app-compose.
///
/// `compose_hash` is derived from `app_compose` here, so the two cannot
/// disagree. `os_image_hash` is normalized (lowercased, `sha256:` prefix
/// stripped) so it satisfies the registry's `^[0-9a-f]{64}$` pattern.
/// The `notes` string references the git tag + commit so an operator reading
/// the allow-list can trace a row back to the release that produced it.
#[must_use]
pub fn build_admin_request(
    app_compose: &str,
    os_image_hash: &str,
    image_ref: &str,
    network: Network,
    provenance: &GitProvenance,
) -> AdminImageVersionRequest {
    AdminImageVersionRequest {
        compose_hash: app_compose_hash(app_compose),
        os_image_hash: normalize_hash(os_image_hash),
        app_compose: app_compose.to_owned(),
        features: IMAGE_FEATURES.iter().map(ToString::to_string).collect(),
        notes: Some(release_notes(network, provenance)),
        git_repo: provenance.repo.clone(),
        git_commit: provenance.commit.clone(),
        git_tag: provenance.tag.clone(),
        image_ref: Some(image_ref.to_owned()),
    }
}

/// Compose the human-readable `notes` for a published version.
///
/// References the network plus whichever of tag/commit are known, so the
/// registry row is traceable to the exact release build.
#[must_use]
pub fn release_notes(network: Network, provenance: &GitProvenance) -> String {
    use std::fmt::Write as _;

    let mut notes = format!("gm-miner {network} — auto-published by release CI");
    match (&provenance.tag, &provenance.commit) {
        // `write!` into a String is infallible; the result is discarded.
        (Some(tag), Some(commit)) => {
            let _ = write!(notes, " ({tag}, {commit})");
        }
        (Some(tag), None) => {
            let _ = write!(notes, " ({tag})");
        }
        (None, Some(commit)) => {
            let _ = write!(notes, " ({commit})");
        }
        (None, None) => {}
    }
    notes
}

/// Resolve the registry base URL a network's versions publish to.
///
/// A network's `ImageVersion` row only lives in that network's registry,
/// because the `GM_NETWORK` literal in the rendered compose makes the
/// `compose_hash` network-specific. An explicit override (the workflow's
/// per-network secret URL, or a local test) wins over the built-in default.
#[must_use]
pub fn registry_url_for(network: Network, override_url: Option<&str>) -> String {
    override_url.map_or_else(|| network.default_registry_url().to_owned(), str::to_owned)
}

/// POST a computed version to a network's registry admin endpoint.
///
/// The endpoint is an idempotent upsert keyed on `(compose_hash,
/// os_image_hash)`: a first publish inserts, a re-publish of the same
/// release updates in place. Returns the server's `action` field
/// (`inserted` / `updated`) for logging.
///
/// # Errors
/// Returns an error if the request fails at the network level, the admin key
/// is rejected (401), or the server returns any other non-2xx status.
pub async fn post_admin_image_version(
    registry_url: &str,
    admin_key: &str,
    body: &AdminImageVersionRequest,
) -> Result<String> {
    let client = crate::client::build_http_client()?;
    if body
        .features
        .iter()
        .any(|feature| feature == "upstream-model-hop")
    {
        let capabilities_url = format!("{registry_url}{}", crate::client::CAPABILITIES_PATH);
        let capabilities_response = client
            .get(&capabilities_url)
            .send()
            .await
            .with_context(|| format!("GET {capabilities_url}"))?;
        let capabilities_status = capabilities_response.status();
        if !capabilities_status.is_success() {
            bail!(
                "registry does not advertise capability 'upstream-model-echo': GET {} returned {capabilities_status}",
                crate::client::CAPABILITIES_PATH
            );
        }
        let capabilities_body = capabilities_response
            .json::<serde_json::Value>()
            .await
            .context("parse registry capability response")?;
        let advertised = crate::client::capability_is_advertised(
            &capabilities_body,
            crate::client::UPSTREAM_MODEL_ECHO_CAPABILITY,
        )
        .context("validate registry capability response")?;
        if !advertised {
            bail!(
                "registry does not advertise capability '{}' in {}",
                crate::client::UPSTREAM_MODEL_ECHO_CAPABILITY,
                crate::client::CAPABILITIES_PATH
            );
        }
    }
    let url = format!("{registry_url}{ADMIN_IMAGE_VERSIONS_PATH}");

    let resp = client
        .post(&url)
        .header(REGISTRY_ADMIN_KEY_HEADER, admin_key)
        .json(body)
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;

    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        bail!(
            "registry rejected the admin key (401) at {url}; check the \
             REGISTRY_ADMIN_KEY for {registry_url}"
        );
    }
    if !status.is_success() {
        let detail = resp.text().await.unwrap_or_default();
        bail!("POST {ADMIN_IMAGE_VERSIONS_PATH} failed ({status}): {detail}");
    }

    let parsed: serde_json::Value = resp
        .json()
        .await
        .context("parse POST /admin/image-versions response")?;
    Ok(parsed
        .get("action")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("ok")
        .to_owned())
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests intentionally panic on unexpected values"
)]
mod publication_tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn image_publication_requires_the_upstream_model_echo_capability() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(crate::client::CAPABILITIES_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "capabilities": ["other-capability"]
            })))
            .mount(&server)
            .await;
        let body = build_admin_request(
            "{}",
            &"b".repeat(64),
            "ghcr.io/taostat/gm-miner@sha256:abc",
            Network::Testnet,
            &GitProvenance::default(),
        );

        let error = post_admin_image_version(&server.uri(), "admin-key", &body)
            .await
            .expect_err("an image carrying upstream-model-hop must be fenced");
        assert!(
            error.to_string().contains("upstream-model-echo"),
            "{error:#}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn image_publication_rejects_a_malformed_capability_list() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(crate::client::CAPABILITIES_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "capabilities": ["upstream-model-echo", false]
            })))
            .mount(&server)
            .await;
        let body = build_admin_request(
            "{}",
            &"b".repeat(64),
            "ghcr.io/taostat/gm-miner@sha256:abc",
            Network::Testnet,
            &GitProvenance::default(),
        );

        let error = post_admin_image_version(&server.uri(), "admin-key", &body)
            .await
            .expect_err("a malformed capability list must be a hard fence");
        assert!(format!("{error:#}").contains("non-string"), "{error:#}");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn image_publication_posts_after_the_upstream_model_echo_capability() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(crate::client::CAPABILITIES_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "capabilities": [crate::client::UPSTREAM_MODEL_ECHO_CAPABILITY]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(ADMIN_IMAGE_VERSIONS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "action": "inserted"
            })))
            .mount(&server)
            .await;
        let body = build_admin_request(
            "{}",
            &"b".repeat(64),
            "ghcr.io/taostat/gm-miner@sha256:abc",
            Network::Testnet,
            &GitProvenance::default(),
        );

        assert_eq!(
            post_admin_image_version(&server.uri(), "admin-key", &body)
                .await
                .expect("capability-admitted publication"),
            "inserted"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "tests intentionally panic on unexpected values"
)]
mod tests {
    use super::*;

    fn provenance() -> GitProvenance {
        GitProvenance {
            tag: Some("v0.1.2".to_owned()),
            commit: Some("a".repeat(40)),
            repo: Some("taostat/gm-miner".to_owned()),
        }
    }

    #[test]
    fn registry_url_defaults_per_network() {
        assert_eq!(
            registry_url_for(Network::Testnet, None),
            "https://test-registry.saygm.com"
        );
        assert_eq!(
            registry_url_for(Network::Mainnet, None),
            "https://registry.saygm.com"
        );
    }

    #[test]
    fn registry_url_override_wins() {
        assert_eq!(
            registry_url_for(Network::Testnet, Some("https://local.test")),
            "https://local.test"
        );
    }

    /// The OS hash is normalized to bare lowercase hex so it satisfies the
    /// registry's `^[0-9a-f]{64}$` pattern even when passed uppercased or
    /// `sha256:`-prefixed.
    #[test]
    fn admin_request_normalizes_the_os_image_hash() {
        let req = build_admin_request(
            "{}",
            "sha256:DEF456",
            "ghcr.io/taostat/gm-miner@sha256:abc",
            Network::Testnet,
            &provenance(),
        );
        assert_eq!(req.os_image_hash, "def456");
    }

    /// The registry approves a new version only when `compose_hash` is the
    /// SHA-256 of the exact `app_compose` bytes it receives.
    #[test]
    fn admin_request_sends_the_app_compose_its_hash_was_computed_from() {
        let image_ref = "ghcr.io/taostat/gm-miner@sha256:3d292284becadcfaf4b722cb5f8183f911429d56090079eafed00fac601267a6";
        let key_provider_id = "ca-registry-default";
        let app_compose =
            crate::compose_hash::render_app_compose(image_ref, Network::Testnet, key_provider_id)
                .unwrap();
        let req = build_admin_request(
            &app_compose,
            crate::compose_hash::PINNED_OS_IMAGE_HASH,
            image_ref,
            Network::Testnet,
            &provenance(),
        );
        let json = serde_json::to_value(&req).unwrap();

        let sent = json["app_compose"].as_str().unwrap();
        assert_eq!(sent, app_compose);
        assert_eq!(
            json["compose_hash"],
            crate::compose_hash::compute_compose_hash(image_ref, Network::Testnet, key_provider_id)
                .unwrap()
        );
        assert_eq!(
            json["compose_hash"].as_str().unwrap(),
            app_compose_hash(sent)
        );
    }

    /// Provenance flows into the structured git fields and the `image_ref` is
    /// carried verbatim.
    #[test]
    fn admin_request_carries_provenance() {
        let req = build_admin_request(
            "{}",
            "def",
            "ghcr.io/taostat/gm-miner@sha256:abc",
            Network::Mainnet,
            &provenance(),
        );
        assert_eq!(req.git_tag.as_deref(), Some("v0.1.2"));
        assert_eq!(req.git_commit.as_deref(), Some(&"a".repeat(40)[..]));
        assert_eq!(req.git_repo.as_deref(), Some("taostat/gm-miner"));
        assert_eq!(
            req.image_ref.as_deref(),
            Some("ghcr.io/taostat/gm-miner@sha256:abc")
        );
    }

    /// `status` is never serialized: the registry defaults it to `supported`,
    /// and omitting it keeps the body minimal and matches that default.
    #[test]
    fn admin_request_omits_status_and_empty_options() {
        let req = build_admin_request(
            "{}",
            "def",
            "ghcr.io/taostat/gm-miner@sha256:abc",
            Network::Testnet,
            &GitProvenance::default(),
        );
        let json = serde_json::to_value(&req).unwrap();
        let obj = json.as_object().unwrap();
        assert!(!obj.contains_key("status"));
        assert!(!obj.contains_key("git_tag"));
        assert!(!obj.contains_key("git_commit"));
        assert!(!obj.contains_key("git_repo"));
        // Required fields and notes always serialize.
        assert!(obj.contains_key("compose_hash"));
        assert!(obj.contains_key("os_image_hash"));
        assert!(obj.contains_key("app_compose"));
        assert!(obj.contains_key("notes"));
        assert!(obj.contains_key("image_ref"));
        // Every published row carries this release's capability stamp.
        assert_eq!(
            json["features"],
            serde_json::json!([
                "upstream-key-slots",
                "upstream-model-hop",
                BEDROCK_MANTLE_IMAGE_FEATURE,
                "deepinfra-native-images",
                "chutes-verified-chat",
                "kubetee-attested-chat",
                "kubetee-no-retry-images",
                "video-jobs-v1",
                "engy-video-v2"
            ]),
        );
    }

    #[test]
    fn notes_reference_tag_and_commit() {
        let notes = release_notes(Network::Testnet, &provenance());
        assert!(notes.contains("testnet"));
        assert!(notes.contains("v0.1.2"));
        assert!(notes.contains(&"a".repeat(40)));
    }

    #[test]
    fn notes_degrade_when_provenance_missing() {
        let notes = release_notes(Network::Mainnet, &GitProvenance::default());
        assert!(notes.contains("mainnet"));
        assert!(!notes.contains('('));
    }

    #[test]
    fn notes_tag_only() {
        let prov = GitProvenance {
            tag: Some("v9.9.9".to_owned()),
            ..GitProvenance::default()
        };
        let notes = release_notes(Network::Testnet, &prov);
        assert!(notes.contains("(v9.9.9)"));
    }
}
