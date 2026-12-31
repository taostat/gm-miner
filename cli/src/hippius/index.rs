use std::{collections::BTreeSet, io::Write as _, path::Path};

use anyhow::{anyhow, ensure, Context as _, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{digest, present, read};
use crate::config;

// Hippius CLI v0.29.0, app_verify/fetch.rs PINNED_RELEASE_KEY_V1_HEX.
const KEY: &str = "06f598500e78f0241737184c7fb12516b38b55d2259d1a02c98371b99e53b128";
const V1: &str = "hippius.app-image-index-head.v1";
const V11: &str = "hippius.app-image-index-head.v1_1";
const BASE: &str = "/compute/app-engine/manifests";
const MAX_AGE: u64 = 7 * 24 * 3600;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    schema: String,
    seq: u64,
    issued_at: u64,
    key_id: String,
    entries_sha256: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    entries_len: Option<u32>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    entries_root: Option<String>,
    revoked: Vec<String>,
    signature_b64: String,
}

// The API command can reorder keys. Serialize in the publisher's compact wire order.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: String,
    entries: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    manifest_sha256: String,
    key_id: String,
    signature_b64: String,
}

fn hash(value: &str) -> Result<[u8; 32]> {
    ensure!(digest(value), "Malformed release digest");
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes)?;
    Ok(bytes)
}

fn signature(value: &str) -> Result<Signature> {
    let invalid = "Invalid release signature encoding";
    let bytes = STANDARD.decode(value).map_err(|_| anyhow!(invalid))?;
    Signature::from_slice(&bytes).map_err(|_| anyhow!(invalid))
}

impl Head {
    fn verify(&self, key: &VerifyingKey) -> Result<()> {
        ensure!(
            self.key_id == hex::encode(Sha256::digest(key.as_bytes()))
                && self.seq > 0
                && self.revoked.len() <= 4096
                && self.revoked.windows(2).all(|pair| pair[0] < pair[1]),
            "Malformed or untrusted release head"
        );
        let mut message = match (self.schema.as_str(), self.entries_len, &self.entries_root) {
            (V1, None, None) => b"HIPPIUS_APP_IMAGE_INDEX_HEAD_V1\0".to_vec(),
            (V11, Some(1..), Some(_)) => b"HIPPIUS_APP_IMAGE_INDEX_HEAD_V1_1\0".to_vec(),
            _ => anyhow::bail!("Malformed App Engine release head"),
        };
        message.extend(self.seq.to_be_bytes());
        message.extend(hash(&self.entries_sha256)?);
        if let (Some(len), Some(root)) = (self.entries_len, &self.entries_root) {
            message.extend(len.to_be_bytes());
            message.extend(hash(root)?);
        }
        message.extend(self.issued_at.to_be_bytes());
        message.extend(u32::try_from(self.revoked.len())?.to_be_bytes());
        for item in &self.revoked {
            message.extend(hash(item)?);
        }
        key.verify_strict(&message, &signature(&self.signature_b64)?)
            .context("Invalid App Engine release head signature")
    }

    fn remember(&self, path: &Path, key: &VerifyingKey, now: u64) -> Result<()> {
        self.verify(key)?;
        ensure!(
            self.issued_at <= now.saturating_add(300)
                && now.saturating_sub(self.issued_at) <= MAX_AGE,
            "App Engine release head is stale or in the future"
        );
        match path.symlink_metadata() {
            Ok(meta) => {
                let invalid = "Invalid cached App Engine release head";
                ensure!(meta.is_file() && meta.len() <= 1024 * 1024, invalid);
                let old: Self =
                    serde_json::from_slice(&std::fs::read(path)?).map_err(|_| anyhow!(invalid))?;
                old.verify(key)?;
                let same = self.schema == old.schema
                    && self.entries_sha256 == old.entries_sha256
                    && self.entries_len == old.entries_len
                    && self.entries_root == old.entries_root
                    && self.revoked == old.revoked;
                ensure!(
                    self.issued_at >= old.issued_at
                        && !(old.schema == V11 && self.schema == V1)
                        && old
                            .revoked
                            .iter()
                            .all(|r| self.revoked.binary_search(r).is_ok())
                        && (self.seq > old.seq || (self.seq == old.seq && same)),
                    "App Engine release rollback or conflicting signed head"
                );
                if same && self.seq == old.seq && self.issued_at == old.issued_at {
                    return Ok(());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let dir = path.parent().context("Missing release cache directory")?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&serde_json::to_vec(self)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(path)?;
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    fn checkpoint(&self, key: &VerifyingKey) -> Result<()> {
        config::with_config_lock(|| {
            let path = config::config_path().with_file_name("hippius-index-head.json");
            self.remember(&path, key, Utc::now().timestamp().try_into()?)
        })
    }

    fn verify_index(&self, index: &Index, key: &VerifyingKey) -> Result<()> {
        let wire = serde_json::to_vec(index)?;
        ensure!(
            index.schema == "hippius.app-image-index.v1"
                && !index.entries.is_empty()
                && wire.len() <= 4 * 1024 * 1024
                && hex::encode(Sha256::digest(wire)) == self.entries_sha256,
            "Invalid App Engine index or signed digest mismatch"
        );
        if let (Some(len), Some(root)) = (self.entries_len, &self.entries_root) {
            ensure!(
                index.entries.len() == usize::try_from(len)?
                    && merkle(&index.entries)? == hash(root)?,
                "App Engine index length or Merkle root mismatch"
            );
        }
        let mut seen = BTreeSet::new();
        let mut candidate = false;
        for entry in &index.entries {
            let manifest = hash(&entry.manifest_sha256)?;
            ensure!(
                seen.insert(manifest) && digest(&entry.key_id),
                "Duplicate or malformed App Engine release"
            );
            let sig = signature(&entry.signature_b64)?;
            if entry.key_id == self.key_id {
                let mut message = b"HIPPIUS_APP_IMAGE_MANIFEST_SIG_V1\0".to_vec();
                message.extend(manifest);
                key.verify_strict(&message, &sig)
                    .context("Invalid App Engine manifest signature")?;
                candidate |= self.revoked.binary_search(&entry.manifest_sha256).is_err();
            }
        }
        ensure!(
            candidate,
            "No unrevoked App Engine manifest signed by the pinned key"
        );
        Ok(())
    }
}

// RFC 9162 splits at the largest power of two strictly smaller than the tree.
fn merkle(entries: &[Entry]) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    if let [leaf] = entries {
        h.update([0]);
        h.update(serde_json::to_vec(leaf)?);
    } else {
        let (left, right) = entries.split_at(entries.len().next_power_of_two() / 2);
        h.update([1]);
        h.update(merkle(left)?);
        h.update(merkle(right)?);
    }
    Ok(h.finalize().into())
}

pub(super) async fn check(hipc: &super::Cli) -> Result<()> {
    let key = VerifyingKey::from_bytes(&hash(KEY)?)?;
    let head: Head = read(hipc, &["api", "GET", &format!("{BASE}/index-head.json")])
        .await
        .context("Cannot read the App Engine release head")?;
    // A signed withdrawal survives even a broken index download.
    head.checkpoint(&key)?;
    let path = format!("{BASE}/index-{}.json", head.entries_sha256);
    let index: Index = read(hipc, &["api", "GET", &path]).await?;
    head.verify_index(&index, &key)?;
    // Another process may have seen a newer head while we fetched the index.
    head.checkpoint(&key)
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assertions check synthetic signed fixtures"
)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    #[test]
    #[ignore = "requires an offline archive of the public Hippius release index and head"]
    fn published_index_wire_format() -> Result<()> {
        let archive = std::path::PathBuf::from(std::env::var("GM_HIPPIUS_INDEX_ARCHIVE")?);
        let head: Head = serde_json::from_slice(&std::fs::read(archive.join("index-head.json"))?)?;
        let wire = std::fs::read(archive.join("index.json"))?;
        let index: Index = serde_json::from_slice(&wire)?;
        ensure!(
            serde_json::to_vec(&index)? == wire,
            "Publisher serialization changed"
        );
        let key = VerifyingKey::from_bytes(&hash(KEY)?)?;
        head.verify(&key)?;
        head.verify_index(&index, &key)
    }

    fn fixture(
        seq: u64,
        issued: u64,
        schema: &str,
        revoked: &[u8],
        bad_entry: bool,
    ) -> Result<(Head, Index, VerifyingKey)> {
        let signer =
            Ed25519KeyPair::from_seed_unchecked(&[23; 32]).map_err(|_| anyhow!("fixture key"))?;
        let key = VerifyingKey::from_bytes(signer.public_key().as_ref().try_into()?)?;
        let key_id = hex::encode(Sha256::digest(key.as_bytes()));
        let mut wire = vec![];
        let mut leaves = vec![];
        for n in 1..=3 {
            let digest = [n; 32];
            let signed = if bad_entry && n == 3 { [0; 32] } else { digest };
            let sig =
                signer.sign(&[b"HIPPIUS_APP_IMAGE_MANIFEST_SIG_V1\0".as_slice(), &signed].concat());
            let item = json!({"manifest_sha256":hex::encode(digest), "key_id":key_id, "signature_b64":STANDARD.encode(sig.as_ref())});
            leaves.push(Sha256::digest([&[0], item.to_string().as_bytes()].concat()));
            wire.push(item);
        }
        let index = json!({"schema":"hippius.app-image-index.v1","entries":wire});
        let sha = Sha256::digest(index.to_string());
        let mut head = json!({"schema":schema,"seq":seq,"issued_at":issued,"key_id":key_id,"entries_sha256":hex::encode(sha),
            "revoked":revoked.iter().map(|n|hex::encode([*n;32])).collect::<Vec<_>>()});
        let mut msg = if schema == V1 {
            b"HIPPIUS_APP_IMAGE_INDEX_HEAD_V1\0".to_vec()
        } else {
            b"HIPPIUS_APP_IMAGE_INDEX_HEAD_V1_1\0".to_vec()
        };
        msg.extend(seq.to_be_bytes());
        msg.extend(sha);
        if schema == V11 {
            let node = |l: &[u8], r: &[u8]| Sha256::digest([&[1], l, r].concat());
            let root = node(&node(&leaves[0], &leaves[1]), &leaves[2]);
            head["entries_len"] = json!(3);
            head["entries_root"] = json!(hex::encode(root));
            msg.extend(3u32.to_be_bytes());
            msg.extend(root);
        }
        msg.extend(issued.to_be_bytes());
        msg.extend(u32::try_from(revoked.len())?.to_be_bytes());
        for n in revoked {
            msg.extend([*n; 32]);
        }
        head["signature_b64"] = json!(STANDARD.encode(signer.sign(&msg).as_ref()));
        Ok((
            serde_json::from_value(head)?,
            serde_json::from_value(index)?,
            key,
        ))
    }

    #[test]
    fn signatures_index_commitments_and_withdrawals() -> Result<()> {
        for version in [V1, V11] {
            let (mut head, mut index, key) = fixture(5, NOW, version, &[1, 2], false)?;
            head.verify(&key)?;
            head.verify_index(&index, &key)?;
            assert!(head
                .verify(&VerifyingKey::from_bytes(&hash(KEY)?)?)
                .is_err());
            if version == V11 {
                head.entries_root = Some("0".repeat(64));
                assert!(head.verify_index(&index, &key).is_err());
            }
            index.entries.swap(0, 1);
            assert!(head.verify_index(&index, &key).is_err());
            head.revoked.clear();
            assert!(head.verify(&key).is_err());
            for (revoked, bad) in [(&[1, 2, 3][..], false), (&[][..], true)] {
                let (head, index, key) = fixture(6, NOW, version, revoked, bad)?;
                head.verify(&key)?;
                assert!(head.verify_index(&index, &key).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn durable_floor_advances_before_download_and_survives_corruption() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("head.json");
        let remember = |seq, time, version, revoked: &[u8]| -> Result<()> {
            let (head, _, key) = fixture(seq, time, version, revoked, false)?;
            head.remember(&path, &key, NOW)
        };
        assert!(remember(1, NOW - MAX_AGE - 1, V1, &[]).is_err());
        assert!(remember(1, NOW + 301, V1, &[]).is_err());
        assert!(!path.exists());
        remember(4, NOW - 5, V1, &[])?;
        remember(5, NOW - 1, V11, &[1])?;
        remember(5, NOW, V11, &[1])?;
        let before = std::fs::read(&path)?;
        for (seq, time, version, revoked) in [
            (4, NOW, V11, &[1][..]),
            (6, NOW - 1, V11, &[1]),
            (6, NOW, V1, &[1]),
            (6, NOW, V11, &[]),
            (5, NOW, V11, &[1, 2]),
            (6, NOW, V11, &[2, 1]),
            (6, NOW, V11, &[1, 1]),
        ] {
            assert!(remember(seq, time, version, revoked).is_err());
            assert_eq!(before, std::fs::read(&path)?);
        }
        std::fs::write(&path, b"broken")?;
        assert!(remember(7, NOW, V11, &[1]).is_err());
        Ok(())
    }
}
