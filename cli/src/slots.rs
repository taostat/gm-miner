//! Upstream provider key slot parsing and id derivation.
//!
//! Multi-key values ride the existing provider key environment variables as
//! semicolon-separated segments. This module is the single implementation used
//! by the CLI's registration body and by the hidden boot helper that fans keys
//! out into per-slot Envoy environment variables.

use std::collections::{BTreeMap, HashSet};

use anyhow::{bail, Context as _, Result};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;

use strum::IntoEnumIterator as _;

use crate::config::ProviderKeys;
use crate::types::Provider;

const MAX_PROVIDER_SLOTS: usize = 8;
const SLOT_ID_LEN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySlot {
    pub id: String,
    pub key: String,
}

fn trim_ascii(value: &str) -> &str {
    value.trim_matches(|c: char| c.is_ascii_whitespace())
}

#[must_use]
pub fn has_semicolon(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.contains(';'))
}

/// Derive the opaque 12-character slot id for one provider key.
///
/// `node_secret` is used as UTF-8 bytes exactly as stored; it is not decoded
/// from hex first.
///
/// # Errors
/// Returns an error if the HMAC implementation rejects the key material.
pub fn derive_slot_id(provider: &str, provider_key: &str, node_secret: &str) -> Result<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(node_secret.as_bytes())
        .context("initialize slot id HMAC")?;
    mac.update(provider.as_bytes());
    mac.update(b":");
    mac.update(provider_key.as_bytes());
    let digest = mac.finalize().into_bytes();
    Ok(BASE32_NOPAD.encode(&digest)[..SLOT_ID_LEN].to_owned())
}

/// Parse a provider key env var and return de-duplicated slots in input order.
///
/// Empty segments are fatal, and the raw segment count is capped before
/// de-duplication so a long repeated list cannot bypass the protocol limit.
///
/// # Errors
/// Returns an error when the list has an empty segment, more than 8 raw
/// segments, or a slot id cannot be derived.
pub fn parse_key_slots(provider: &str, raw: &str, node_secret: &str) -> Result<Vec<KeySlot>> {
    let segments: Vec<&str> = raw.split(';').collect();
    if segments.len() > MAX_PROVIDER_SLOTS {
        bail!(
            "{provider} key configuration has {} semicolon-separated entries; \
             at most {MAX_PROVIDER_SLOTS} upstream key slots are supported",
            segments.len()
        );
    }

    let mut seen = HashSet::new();
    let mut slots = Vec::new();
    for (idx, segment) in segments.iter().enumerate() {
        let key = trim_ascii(segment);
        if key.is_empty() {
            bail!(
                "{provider} key configuration contains an empty slot at position {}; \
                 remove the extra semicolon or fill in the key",
                idx + 1
            );
        }
        let id = derive_slot_id(provider, key, node_secret)?;
        if seen.insert(id.clone()) {
            slots.push(KeySlot {
                id,
                key: key.to_owned(),
            });
        }
    }
    Ok(slots)
}

fn add_provider_slots(
    out: &mut BTreeMap<String, Vec<String>>,
    provider: &str,
    raw: Option<&str>,
    node_secret: &str,
) -> Result<()> {
    let Some(raw) = raw.map(trim_ascii).filter(|v| !v.is_empty()) else {
        return Ok(());
    };
    let slots = parse_key_slots(provider, raw, node_secret)?;
    if !slots.is_empty() {
        out.insert(
            provider.to_owned(),
            slots.into_iter().map(|slot| slot.id).collect(),
        );
    }
    Ok(())
}

/// Compute registry-advertised provider slot ids for direct and cloud
/// upstreams.
///
/// A selected qualified cloud upstream contributes exactly one slot for its
/// provider; the cloud key is single-slot while direct providers retain their
/// existing semicolon-separated behavior. Bedrock model admission comes from
/// the network-selected registry binding snapshot and uses the Anthropic
/// provider namespace with the measured adapter. Configured Bedrock Runtime
/// credentials add one `amazon` slot derived from the secret access key.
///
/// # Errors
/// Returns an error when a cloud-backend key contains `;`, or when any direct
/// provider key list is invalid.
pub fn provider_slots_for_keys(
    keys: &ProviderKeys,
    node_secret: &str,
) -> Result<BTreeMap<String, Vec<String>>> {
    validate_cloud_backend_single_keys(keys)?;
    // Walks `direct_key` rather than listing direct providers here: it already
    // nulls a provider routed to a cloud backend, and `add_provider_slots`
    // no-ops on a null value. This preserves the direct-provider slot behavior
    // while leaving cloud slots to the explicit adapter branches below.
    let mut slots = BTreeMap::new();
    for provider in Provider::iter() {
        if let Some((_, value)) = keys.direct_key(&provider) {
            add_provider_slots(&mut slots, provider.as_str(), value, node_secret)?;
        }
    }

    if keys.anthropic_upstream.as_deref() == Some("foundry") {
        add_provider_slots(
            &mut slots,
            "anthropic",
            keys.azure_foundry_api_key.as_deref(),
            node_secret,
        )?;
    }
    if keys.anthropic_upstream.as_deref() == Some("bedrock") {
        add_provider_slots(
            &mut slots,
            "anthropic",
            keys.bedrock_messages_key(),
            node_secret,
        )?;
    }
    if keys.openai_upstream.as_deref() == Some("azure") {
        add_provider_slots(
            &mut slots,
            "openai",
            keys.azure_openai_api_key.as_deref(),
            node_secret,
        )?;
    }
    add_provider_slots(
        &mut slots,
        "amazon",
        keys.bedrock_runtime_secret(),
        node_secret,
    )?;
    Ok(slots)
}

/// Cloud backend key vars are intentionally single-slot in v1.
///
/// # Errors
/// Returns an error when a selected Bedrock or Azure key contains `;`.
pub fn validate_cloud_backend_single_keys(keys: &ProviderKeys) -> Result<()> {
    if has_semicolon(keys.bedrock_runtime_secret_access_key.as_deref()) {
        bail!("BEDROCK_RUNTIME_SECRET_ACCESS_KEY cannot contain ';' because Bedrock Runtime uses a single slot");
    }
    if keys.anthropic_upstream.as_deref() == Some("bedrock")
        && has_semicolon(keys.bedrock_api_key.as_deref())
    {
        bail!(
            "BEDROCK_API_KEY cannot contain ';' when ANTHROPIC_UPSTREAM=bedrock; \
             cloud backends are single-slot in this release"
        );
    }
    if keys.anthropic_upstream.as_deref() == Some("foundry")
        && has_semicolon(keys.azure_foundry_api_key.as_deref())
    {
        bail!(
            "AZURE_FOUNDRY_API_KEY cannot contain ';' when ANTHROPIC_UPSTREAM=foundry; \
             cloud backends are single-slot in this release"
        );
    }
    if keys.openai_upstream.as_deref() == Some("azure")
        && has_semicolon(keys.azure_openai_api_key.as_deref())
    {
        bail!(
            "AZURE_OPENAI_API_KEY cannot contain ';' when OPENAI_UPSTREAM=azure; \
             cloud backends are single-slot in this release"
        );
    }
    Ok(())
}

/// Reject semicolon-separated direct keys when the deploy target image
/// cannot fan them out.
///
/// A legacy image's entrypoint passes the raw value as ONE credential —
/// every provider request would fail against a key like `sk-a;sk-b`.
///
/// # Errors
/// Returns an error naming the offending env var when any configured
/// direct-provider key holds multiple segments.
pub fn reject_multikey_for_legacy_image(keys: &ProviderKeys) -> Result<()> {
    for (var, value) in active_direct_keys(keys) {
        if has_semicolon(value) {
            bail!(
                "{var} holds multiple keys but the selected image predates upstream                  key slots; deploy a slot-capable version (newer --version) or drop                  the extra keys"
            );
        }
    }
    Ok(())
}

/// The direct-provider key env vars the deployed image would actually
/// read: keys sidelined by a cloud upstream selector are excluded, so a
/// stale semicolon value there never blocks a deploy. Delegates to
/// [`ProviderKeys::direct_keys`], which walks every `Provider` variant
/// through a compile-time-exhaustive match rather than a literal here that
/// a new provider could silently miss.
fn active_direct_keys(
    keys: &ProviderKeys,
) -> impl Iterator<Item = (&'static str, Option<&str>)> + '_ {
    keys.direct_keys()
}

#[must_use]
pub fn shell_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

/// Render shell exports for `start.sh` to eval without logging.
///
/// # Errors
/// Returns an error when the provider key list is invalid.
pub fn render_slot_env_exports(provider: &str, raw: &str, node_secret: &str) -> Result<String> {
    let slots = parse_key_slots(provider, raw, node_secret)?;
    let prefix = provider.to_ascii_uppercase();
    let export_prefix = format!("GM_{prefix}");

    let mut out = String::new();
    let mut ids = Vec::with_capacity(slots.len());
    for (idx, slot) in slots.iter().enumerate() {
        let slot_num = idx + 1;
        ids.push(slot.id.as_str());
        out.push_str("export ");
        out.push_str(&export_prefix);
        out.push_str("_KEY_SLOT_");
        out.push_str(&slot_num.to_string());
        out.push('=');
        out.push_str(&shell_quote(&slot.key));
        out.push('\n');
    }
    out.push_str("export ");
    out.push_str(&export_prefix);
    out.push_str("_SLOT_IDS=");
    out.push_str(&shell_quote(&ids.join(";")));
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test assertions intentionally panic on unexpected values"
)]
mod tests {
    use super::*;

    const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn qualified_cloud_backend_advertises_one_slot_and_keeps_direct_slots() {
        let keys = ProviderKeys {
            anthropic_upstream: Some("foundry".to_owned()),
            azure_foundry_api_key: Some("foundry-key".to_owned()),
            google: Some("g-a;g-b".to_owned()),
            ..ProviderKeys::default()
        };
        let slots = provider_slots_for_keys(&keys, SECRET).expect("mixed setup deploys");
        assert_eq!(slots["anthropic"].len(), 1);
        assert_eq!(slots["gemini"].len(), 2);
    }

    #[test]
    fn qualified_cloud_slot_id_uses_cloud_provider_namespace() {
        let keys = ProviderKeys {
            anthropic_upstream: Some("foundry".to_owned()),
            azure_foundry_api_key: Some("foundry-key".to_owned()),
            ..ProviderKeys::default()
        };
        let slots = provider_slots_for_keys(&keys, SECRET).expect("cloud slot");
        let expected = derive_slot_id("anthropic", "foundry-key", SECRET).expect("slot id");
        assert_eq!(slots["anthropic"], [expected]);
    }

    #[test]
    fn qualified_bedrock_advertises_its_single_anthropic_slot() {
        let keys = ProviderKeys {
            anthropic_upstream: Some("bedrock".to_owned()),
            bedrock_api_key: Some("bedrock-key".to_owned()),
            ..ProviderKeys::default()
        };
        let slots = provider_slots_for_keys(&keys, SECRET).expect("Bedrock slot");
        let expected = derive_slot_id("anthropic", "bedrock-key", SECRET).expect("slot id");
        assert_eq!(slots["anthropic"], [expected]);
    }

    #[test]
    fn runtime_only_messages_registers_the_provider_slot_used_by_the_image() {
        let keys = ProviderKeys {
            anthropic_upstream: Some("bedrock".to_owned()),
            bedrock_runtime_access_key_id: Some("AKIAIOSFODNN7EXAMPLE".to_owned()),
            bedrock_runtime_secret_access_key: Some("runtime/secret+key".to_owned()),
            ..ProviderKeys::default()
        };
        keys.validate_upstreams().expect("Runtime without Mantle");
        let slots = provider_slots_for_keys(&keys, SECRET).expect("slots");
        for provider in ["anthropic", "amazon"] {
            assert_eq!(keys.worker_backends()[provider], "bedrock");
            assert_eq!(
                slots[provider],
                [derive_slot_id(provider, "runtime/secret+key", SECRET).expect("slot")]
            );
        }
    }

    #[test]
    fn bedrock_runtime_credentials_advertise_one_amazon_slot() {
        let keys = ProviderKeys {
            bedrock_runtime_access_key_id: Some("AKIAIOSFODNN7EXAMPLE".to_owned()),
            bedrock_runtime_secret_access_key: Some("runtime/secret+key".to_owned()),
            ..ProviderKeys::default()
        };
        let slots = provider_slots_for_keys(&keys, SECRET).expect("runtime slot");
        let expected = derive_slot_id("amazon", "runtime/secret+key", SECRET).expect("slot id");
        assert_eq!(slots["amazon"], [expected]);

        let secret_only = ProviderKeys {
            bedrock_runtime_secret_access_key: Some("runtime/secret+key".to_owned()),
            ..ProviderKeys::default()
        };
        let slots = provider_slots_for_keys(&secret_only, SECRET).expect("no runtime slot");
        assert!(!slots.contains_key("amazon"));
    }

    #[test]
    fn bedrock_runtime_rejects_multiple_amazon_slots() {
        let keys = ProviderKeys {
            bedrock_runtime_access_key_id: Some("AKIAIOSFODNN7EXAMPLE".to_owned()),
            bedrock_runtime_secret_access_key: Some("first;second".to_owned()),
            ..ProviderKeys::default()
        };
        let error = provider_slots_for_keys(&keys, SECRET).expect_err("single Runtime slot");
        assert!(error
            .to_string()
            .contains("BEDROCK_RUNTIME_SECRET_ACCESS_KEY"));
        assert!(keys.validate_upstreams().is_err());
    }

    #[test]
    fn cloud_backend_rejects_cloud_multikey() {
        let keys = ProviderKeys {
            anthropic_upstream: Some("bedrock".to_owned()),
            bedrock_api_key: Some("bedrock-a;bedrock-b".to_owned()),
            ..ProviderKeys::default()
        };
        let err = provider_slots_for_keys(&keys, SECRET).expect_err("multi-key must fail");
        assert!(err.to_string().contains("BEDROCK_API_KEY"));
        assert!(
            !err.to_string().contains("bedrock-a"),
            "no key material in errors"
        );
    }

    #[test]
    fn legacy_image_rejects_multikey_but_allows_single() {
        let mut keys = ProviderKeys {
            anthropic: Some("sk-a;sk-b".to_owned()),
            ..ProviderKeys::default()
        };
        let err = reject_multikey_for_legacy_image(&keys).expect_err("multi-key must fail");
        assert!(err.to_string().contains("ANTHROPIC_API_KEY"));
        assert!(
            !err.to_string().contains("sk-a"),
            "no key material in errors"
        );
        keys.anthropic = Some("sk-single".to_owned());
        reject_multikey_for_legacy_image(&keys).expect("single key is legacy-safe");
        // A semicolon value sidelined by a cloud selector is inert: the
        // image reads BEDROCK_API_KEY instead, so the deploy proceeds.
        keys.anthropic = Some("sk-a;sk-b".to_owned());
        keys.anthropic_upstream = Some("bedrock".to_owned());
        reject_multikey_for_legacy_image(&keys)
            .expect("bedrock sidelines the direct anthropic key");
    }

    #[test]
    fn derives_pinned_slot_vector() {
        let id = derive_slot_id("anthropic", "sk-ant-test-key", SECRET).expect("derive slot id");
        assert_eq!(id, "ZITBCTOEBDW4");
    }

    #[test]
    fn trims_ascii_whitespace_before_deriving() {
        let slots =
            parse_key_slots("anthropic", " \t sk-ant-test-key \r\n", SECRET).expect("parse");
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].key, "sk-ant-test-key");
        assert_eq!(slots[0].id, "ZITBCTOEBDW4");
    }

    #[test]
    fn empty_segment_is_fatal() {
        let err = parse_key_slots("openai", "sk-a; ;sk-b", SECRET).expect_err("must fail");
        assert!(err.to_string().contains("empty slot"));
    }

    #[test]
    fn more_than_eight_segments_is_fatal() {
        let raw = "a;b;c;d;e;f;g;h;i";
        let err = parse_key_slots("gemini", raw, SECRET).expect_err("must fail");
        assert!(err.to_string().contains("at most 8"));
    }

    #[test]
    fn duplicate_keys_are_deduped_preserving_first_order() {
        let slots = parse_key_slots("openai", "sk-openai-a;sk-openai-b;sk-openai-a", SECRET)
            .expect("parse");
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[0].key, "sk-openai-a");
        assert_eq!(slots[1].key, "sk-openai-b");
    }

    #[test]
    fn eight_segments_are_allowed() {
        let slots = parse_key_slots("chutes", "a;b;c;d;e;f;g;h", SECRET).expect("parse");
        assert_eq!(slots.len(), 8);
        let slots = parse_key_slots("zai", "a;b;c;d;e;f;g;h", SECRET).expect("parse");
        assert_eq!(slots.len(), 8);
    }

    #[test]
    fn direct_provider_slots_are_advertised_in_provider_order() {
        let keys = ProviderKeys {
            anthropic: Some("sk-ant-a;sk-ant-b".to_owned()),
            google: Some("AIza".to_owned()),
            zai: Some("zai-key".to_owned()),
            deepinfra: Some("di-a;di-b".to_owned()),
            ..ProviderKeys::default()
        };
        let slots = provider_slots_for_keys(&keys, SECRET).expect("slots");
        assert_eq!(
            slots.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["anthropic", "deepinfra", "gemini", "zai"]
        );
        assert_eq!(slots["anthropic"].len(), 2);
        assert_eq!(slots["gemini"].len(), 1);
        assert_eq!(slots["zai"].len(), 1);
        assert_eq!(slots["deepinfra"].len(), 2);
        assert!(!slots.contains_key("openai"));
    }

    #[test]
    fn kubetee_direct_multikey_is_advertised() {
        let keys = ProviderKeys {
            kubetee: Some("kt-key-a;kt-key-b".to_owned()),
            ..ProviderKeys::default()
        };
        let slots = provider_slots_for_keys(&keys, SECRET).expect("slots");
        assert_eq!(slots["kubetee"].len(), 2);
    }

    #[test]
    fn deepinfra_direct_multikey_is_advertised() {
        let keys = ProviderKeys {
            deepinfra: Some("di-key-a;di-key-b".to_owned()),
            ..ProviderKeys::default()
        };
        let slots = provider_slots_for_keys(&keys, SECRET).expect("slots");
        assert_eq!(slots["deepinfra"].len(), 2);
    }

    #[test]
    fn moonmath_direct_multikey_is_advertised() {
        let keys = ProviderKeys {
            moonmath: Some("mm-key-a;mm-key-b".to_owned()),
            ..ProviderKeys::default()
        };
        let slots = provider_slots_for_keys(&keys, SECRET).expect("slots");
        assert_eq!(slots["moonmath"].len(), 2);
    }

    #[test]
    fn slot_env_exports_are_shell_quoted() {
        let exports =
            render_slot_env_exports("openai", "sk-openai-a;sk'openai-b", SECRET).expect("exports");
        assert!(exports.contains("export GM_OPENAI_KEY_SLOT_1='sk-openai-a'\n"));
        assert!(exports.contains("export GM_OPENAI_KEY_SLOT_2='sk'\\''openai-b'\n"));
        assert!(exports.contains("export GM_OPENAI_SLOT_IDS='"));
    }
}
