use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{
    pkcs8::{EncodePrivateKey as _, KeypairBytes},
    SigningKey, VerifyingKey,
};
use ring::{
    rand::{SecureRandom as _, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair as _},
};

use crate::{hippius_start, network::Network, node_secret};

const IMAGE_PREFIX: &str = "ghcr.io/taostat/gm-miner@sha256:";

const PEM_HEADER: &str = "-----BEGIN PRIVATE KEY-----\n";
const PEM_FOOTER: &str = "\n-----END PRIVATE KEY-----\n";
const PEM_BODY_LEN: usize = 64;

pub struct WorkerKeys {
    pub owner_public_hex: String,
    pub owner_pem: String,
    pub node_secret: String,
}

/// # Errors
/// Returns an error if either random draw or PKCS#8 encoding fails.
pub fn generate_keys() -> Result<WorkerKeys> {
    // Match OpenSSL's Ed25519 PKCS#8 v1: omitting the optional public key yields one 64-column line.
    let mut owner = KeypairBytes {
        secret_key: [0; 32],
        public_key: None,
    };
    SystemRandom::new()
        .fill(&mut owner.secret_key)
        .map_err(|_| anyhow!("generate Hippius owner key"))?;
    let public = SigningKey::from_bytes(&owner.secret_key).verifying_key();
    let der = owner
        .to_pkcs8_der()
        .map_err(|_| anyhow!("encode Hippius owner key"))?;
    let mut owner_pem = String::with_capacity(PEM_HEADER.len() + PEM_BODY_LEN + PEM_FOOTER.len());
    owner_pem.push_str(PEM_HEADER);
    STANDARD.encode_string(der.as_bytes(), &mut owner_pem);
    owner_pem.push_str(PEM_FOOTER);
    Ok(WorkerKeys {
        owner_public_hex: hex::encode(public.as_bytes()),
        owner_pem,
        node_secret: node_secret::generate().context("generate Hippius node secret")?,
    })
}

/// # Errors
/// Rejects a malformed local PEM or a key that cannot sign as the measured owner.
pub fn validate_owner(owner_pem: &str, owner_public_hex: &str) -> Result<()> {
    let invalid = "invalid Hippius owner key file";
    let body = owner_pem
        .strip_prefix(PEM_HEADER)
        .and_then(|s| s.strip_suffix(PEM_FOOTER))
        .filter(|s| s.len() == PEM_BODY_LEN)
        .context(invalid)?;
    let der = STANDARD.decode(body).map_err(|_| anyhow!(invalid))?;
    // PKCS#8 v1 has no embedded public key. Compare the derived key with the measured one.
    let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).map_err(|_| anyhow!(invalid))?;
    ensure!(
        hex::encode(pair.public_key()) == owner_public_hex,
        "Hippius owner key does not match the stored public key"
    );
    Ok(())
}

fn lowercase_hex_32(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Render candidate bytes only. Public image availability and registry approval are external checks.
///
/// # Errors
/// Rejects unpinned images, malformed or weak owner keys, and invalid secret selections.
pub fn render(
    network: Network,
    image: &str,
    owner_public_hex: &str,
    secret_names: &[String],
) -> Result<String> {
    ensure!(
        image
            .strip_prefix(IMAGE_PREFIX)
            .is_some_and(lowercase_hex_32),
        "expected {IMAGE_PREFIX}<64 lowercase hex digits>"
    );
    let mut public = [0; 32];
    ensure!(
        lowercase_hex_32(owner_public_hex)
            && hex::decode_to_slice(owner_public_hex, &mut public).is_ok()
            && VerifyingKey::from_bytes(&public).is_ok_and(|key| !key.is_weak()),
        "expected a valid non-weak Ed25519 owner public key in lowercase hex"
    );

    let mut names = secret_names.iter().map(String::as_str).collect::<Vec<_>>();
    names.sort_unstable();
    hippius_start::validate_secret_names(&names)?;

    Ok(format!(
        include_str!("hippius_package/compose-v1.yaml.tmpl"),
        image = image,
        network = network,
        owner_public_hex = owner_public_hex,
        names = names.join(","),
        declared = names.join("\"\n    - \""),
        mounted = names.join("\"\n      - \""),
    ))
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "fixture construction is fallible and test assertions report differences"
)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use sha2::{Digest as _, Sha256};

    const OWNER: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const NAMES: [&str; 3] = ["ANTHROPIC_API_KEY", "GM_NODE_SECRET", "OPENAI_API_KEY"];

    fn image() -> String {
        format!("{IMAGE_PREFIX}{}", "a".repeat(64))
    }

    #[test]
    fn candidate_v1_bytes_and_policy_are_pinned_per_network() -> Result<()> {
        for (network, hash) in [
            (
                Network::Testnet,
                "a8e8797e55cfac606e442f0b157b34108d883668fe383e79a401b23e0c1781f9",
            ),
            (
                Network::Mainnet,
                "f279df104ef47bc3db66f01a544a1612361fa9b20f98fa8a2b8fa0f6ecc6070c",
            ),
        ] {
            let mut names = NAMES.map(str::to_owned);
            let compose = render(network, &image(), OWNER, &names)?;
            names.reverse();
            assert_eq!(compose, render(network, &image(), OWNER, &names)?);
            assert_eq!(hex::encode(Sha256::digest(compose.as_bytes())), hash);

            let parsed: Value = serde_saphyr::from_str(&compose)?;
            assert_eq!(
                parsed,
                json!({
                    "x-hippius": {
                        "version": 1,
                        "secrets_source": "owner",
                        "secrets_persistence": "memory",
                        "logs": "none",
                        "publish_compose": false,
                        "owner_keys": [format!("ed25519:{OWNER}")],
                        "secrets": NAMES,
                        "tls": {"port": 443, "upstream": "gm-miner:8080", "alpn": ["h2"]}
                    },
                    "services": {"gm-miner": {
                        "image": image(),
                        "entrypoint": ["/usr/local/bin/gmcli", "hippius-start"],
                        "environment": {
                            "GM_NETWORK": network.as_str(),
                            "GM_HIPPIUS_SECRET_NAMES": NAMES.join(",")
                        },
                        "secrets": NAMES,
                        "volumes": [{"type":"tmpfs", "target":"/run/gm-preview"}],
                        "ulimits": {"nofile": {"soft": 65536, "hard": 65536}}
                    }}
                })
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_other_images_and_invalid_owner_keys() {
        let names = NAMES.map(str::to_owned);
        for reference in [
            "ghcr.io/taostat/gm-miner:latest".to_owned(),
            image().replace('@', ":latest@"),
            image().replace("ghcr.io", "localhost"),
            image().replace("taostat", "other"),
            format!("{IMAGE_PREFIX}{}", "A".repeat(64)),
            format!("{IMAGE_PREFIX}deadbeef"),
            format!("{}\"\n    command: \"override", image()),
        ] {
            assert!(render(Network::Testnet, &reference, OWNER, &names).is_err());
        }
        for owner in [
            OWNER.to_uppercase(),
            "00".repeat(32),
            format!("01{}", "00".repeat(31)),
            format!("ed25519:{OWNER}"),
            format!("{OWNER}\n"),
        ] {
            assert!(render(Network::Testnet, &image(), &owner, &names).is_err());
        }
    }

    #[test]
    fn requires_node_and_direct_keys_without_echoing_bad_input() {
        let names = NAMES.map(str::to_owned);
        for missing in [
            &names[..1],
            &names[1..2],
            &[names[0].clone(), names[2].clone()],
        ] {
            assert!(render(Network::Testnet, &image(), OWNER, missing).is_err());
        }
        for bad in [
            "OPENAI_API_KEY",
            "GM_NETWORK",
            "DSTACK_DOCKER_PASSWORD",
            "BEDROCK_API_KEY",
            "OPENAI_API_KEY=secret-value",
            "FAKE\"\n    ports: \"8080:8080",
        ] {
            let mut selected = names.to_vec();
            selected.push(bad.to_owned());
            let rejected = render(Network::Testnet, &image(), OWNER, &selected);
            assert!(rejected.is_err_and(|e| !format!("{e:#}").contains("secret-value")));
        }
    }

    #[test]
    fn rejects_corrupted_or_mismatched_owner_state_without_disclosure() -> Result<()> {
        let keys = generate_keys()?;
        validate_owner(&keys.owner_pem, &keys.owner_public_hex)?;
        assert!(validate_owner(&keys.owner_pem, OWNER).is_err());
        for corrupt in [
            "secret-value".to_owned(),
            format!("{PEM_HEADER}{}{PEM_FOOTER}", "!".repeat(PEM_BODY_LEN)),
            format!("{PEM_HEADER}{}{PEM_FOOTER}", "A".repeat(PEM_BODY_LEN)),
        ] {
            let result = validate_owner(&corrupt, &keys.owner_public_hex);
            assert!(result.is_err_and(|e| format!("{e:#}") == "invalid Hippius owner key file"));
        }
        Ok(())
    }

    #[test]
    fn generated_owner_pem_matches_measured_public_key_and_secrets_stay_local() -> Result<()> {
        let first = generate_keys()?;
        let second = generate_keys()?;
        assert_ne!(first.owner_public_hex, second.owner_public_hex);
        ensure!(
            first.node_secret != second.node_secret,
            "repeated node secret"
        );
        assert!(lowercase_hex_32(&first.node_secret));

        let body = first
            .owner_pem
            .strip_prefix("-----BEGIN PRIVATE KEY-----\n")
            .and_then(|s| s.strip_suffix("\n-----END PRIVATE KEY-----\n"))
            .context("missing PEM armor")?;
        assert_eq!(body.len(), 64);
        let compose = render(
            Network::Mainnet,
            &image(),
            &first.owner_public_hex,
            &NAMES.map(str::to_owned),
        )?;
        assert!(compose.contains(&first.owner_public_hex));
        assert!(!compose.contains(body) && !compose.contains(&first.node_secret));
        Ok(())
    }
}
