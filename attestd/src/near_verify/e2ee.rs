//! NEAR E2EE v4 wire crypto, client side.
//!
//! The whole buyer body travels as one Padme-padded frame sealed with
//! X25519 + HKDF-SHA256 + XChaCha20-Poly1305 to the attested model key; its
//! AAD binds the reply key, endpoint path, outer model and stream flag. Every
//! response frame is sealed under a key derived from that request's X25519
//! secret and a per-response salt, and its AAD binds the request nonce, frame
//! kind, sequence number and finality. Matches `nearai/inference-proxy`
//! e5fc15a `src/encryption_v4.rs` and `src/encryption.rs` (`nacl_v2`).

use anyhow::{bail, ensure, Context, Result};
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::Rng as _;
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::rand::SystemRandom;
use serde_json::{Map, Value};

const SUITE_ED25519: u8 = 0x02;
const REQUEST_DOMAIN: &[u8] = b"nearai-e2ee-request-v4";
const RESPONSE_DOMAIN: &[u8] = b"nearai-e2ee-response-v4";
const RESPONSE_KEY_DOMAIN: &[u8] = b"nearai-e2ee-response-key-v4";
const REQUEST_KEY_INFO: &[u8] = b"ed25519_encryption";
const REQUEST_FRAME_VERSION: u8 = 4;
const REQUEST_FRAME_HEADER: usize = 1 + 8 + 16 + 4;
const RESPONSE_FRAME_HEADER: usize = 4;
const REQUEST_PAD_BLOCK: usize = 256;
const RESPONSE_PAD_BLOCK: usize = 64;
const SALT_LEN: usize = 16;
const XNONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// The largest inner body the model proxy decrypts.
pub const MAX_INNER_BYTES: usize = 32 * 1024 * 1024;

/// The authenticated kind of a response frame, bound into its AAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    Response = 0x01,
    StreamEvent = 0x02,
    StreamEnd = 0x03,
    StreamAbort = 0x04,
}

/// An attested model's Ed25519 signing key and its X25519 encryption form.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ModelKey {
    ed25519: [u8; 32],
    x25519: [u8; 32],
}

impl std::fmt::Debug for ModelKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "ModelKey({})", self.hex())
    }
}

impl ModelKey {
    /// Accept an Ed25519 public key that is a valid curve point of full order.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid or small-order point.
    pub fn from_bytes(ed25519: [u8; 32]) -> Result<Self> {
        let key =
            VerifyingKey::from_bytes(&ed25519).context("model key is not an Ed25519 point")?;
        ensure!(!key.is_weak(), "model key is a small-order Ed25519 point");
        Ok(Self {
            ed25519,
            x25519: key.to_montgomery().to_bytes(),
        })
    }

    #[must_use]
    pub fn hex(&self) -> String {
        hex::encode(self.ed25519)
    }

    #[must_use]
    pub fn ed25519(&self) -> [u8; 32] {
        self.ed25519
    }
}

/// What the request's sender holds to open the response.
pub struct ResponseOpener {
    shared_secret: [u8; 32],
    reply_key: [u8; 32],
    request_nonce: [u8; 16],
    path: &'static str,
    stream: bool,
}

/// A sealed request: the outer JSON body, the reply key to announce, and the
/// opener for its response.
pub struct SealedRequest {
    pub body: Vec<u8>,
    pub reply_key_hex: String,
    pub opener: ResponseOpener,
}

/// The request coordinates bound into the envelope's AAD.
#[derive(Clone, Copy, Debug)]
pub struct Envelope<'a> {
    pub path: &'static str,
    pub model: &'a str,
    /// `None` on endpoints whose outer envelope carries no `stream` field.
    pub stream: Option<bool>,
}

/// Seal `inner` (the exact buyer JSON bytes) to `model_key` with a fresh reply
/// key, X25519 key and request nonce.
///
/// # Errors
///
/// Returns an error when the body is too large or a primitive fails.
pub fn seal(
    inner: &[u8],
    model_key: &ModelKey,
    envelope: Envelope<'_>,
    unix_secs: u64,
) -> Result<SealedRequest> {
    ensure!(
        !inner.is_empty() && inner.len() <= MAX_INNER_BYTES,
        "request body must be 1 to {MAX_INNER_BYTES} bytes"
    );
    let reply_key = SigningKey::from_bytes(&random_bytes())
        .verifying_key()
        .to_bytes();
    let request_nonce: [u8; 16] = random_bytes();
    let frame = request_frame(inner, unix_secs, &request_nonce)?;
    let stream = envelope.stream.unwrap_or(false);
    let aad = request_aad(&reply_key, envelope.path, envelope.model, stream);

    let ephemeral = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("generate X25519 key"))?;
    let ephemeral_public = ephemeral
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("derive X25519 public key"))?;
    let shared_secret = agree_ephemeral(
        ephemeral,
        &UnparsedPublicKey::new(&X25519, model_key.x25519),
        |shared| <[u8; 32]>::try_from(shared),
    )
    .map_err(|_| anyhow::anyhow!("X25519 agreement with the model key failed"))?
    .context("X25519 secret is not 32 bytes")?;
    ensure!(
        shared_secret != [0; 32],
        "X25519 agreement is not contributory"
    );

    let key = hkdf(&[], &shared_secret, &[REQUEST_KEY_INFO])?;
    let xnonce: [u8; XNONCE_LEN] = random_bytes();
    let ciphertext = xchacha_seal(&key, &xnonce, &frame, &aad)?;
    let mut blob = Vec::with_capacity(32 + XNONCE_LEN + ciphertext.len());
    blob.extend_from_slice(ephemeral_public.as_ref());
    blob.extend_from_slice(&xnonce);
    blob.extend_from_slice(&ciphertext);

    let mut outer = Map::new();
    outer.insert("model".to_owned(), Value::from(envelope.model));
    outer.insert(
        "encrypted_request".to_owned(),
        Value::from(hex::encode(blob)),
    );
    if let Some(stream) = envelope.stream {
        outer.insert("stream".to_owned(), Value::from(stream));
    }
    Ok(SealedRequest {
        body: serde_json::to_vec(&outer).context("encode E2EE v4 envelope")?,
        reply_key_hex: hex::encode(reply_key),
        opener: ResponseOpener {
            shared_secret,
            reply_key,
            request_nonce,
            path: envelope.path,
            stream,
        },
    })
}

impl ResponseOpener {
    /// Open one hex response frame expected at `seq` with `kind`, returning
    /// the inner JSON bytes and the salt it was sealed under.
    ///
    /// # Errors
    ///
    /// Returns an error when the frame does not authenticate as exactly that
    /// frame of this request's response, or its padding is not canonical.
    pub fn open(
        &self,
        hex_frame: &str,
        kind: FrameKind,
        seq: u64,
        is_final: bool,
    ) -> Result<(Vec<u8>, [u8; SALT_LEN])> {
        let blob = hex::decode(hex_frame).context("response frame is not hex")?;
        ensure!(
            blob.len() >= SALT_LEN + XNONCE_LEN + TAG_LEN,
            "response frame is too short"
        );
        let (salt, rest) = blob.split_at(SALT_LEN);
        let (xnonce, ciphertext) = rest.split_at(XNONCE_LEN);
        let salt: [u8; SALT_LEN] = salt.try_into().context("response salt")?;
        let mut info = Vec::with_capacity(RESPONSE_KEY_DOMAIN.len() + 1 + 32 + 1 + 16);
        info.extend_from_slice(RESPONSE_KEY_DOMAIN);
        info.push(SUITE_ED25519);
        info.extend_from_slice(&self.reply_key);
        info.push(0);
        info.extend_from_slice(&self.request_nonce);
        let key = hkdf(&salt, &self.shared_secret, &[&info])?;
        let aad = self.response_aad(&salt, kind, seq, is_final);
        let frame = xchacha_open(&key, xnonce, ciphertext, &aad)?;
        Ok((unpad_response_frame(&frame)?.to_vec(), salt))
    }

    fn response_aad(
        &self,
        salt: &[u8; SALT_LEN],
        kind: FrameKind,
        seq: u64,
        is_final: bool,
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(RESPONSE_DOMAIN.len() + 120);
        aad.extend_from_slice(RESPONSE_DOMAIN);
        aad.push(SUITE_ED25519);
        aad.extend_from_slice(&self.reply_key);
        aad.push(0);
        aad.extend_from_slice(&self.request_nonce);
        aad.push(0);
        aad.extend_from_slice(salt);
        aad.push(0);
        aad.extend_from_slice(self.path.as_bytes());
        aad.push(0);
        aad.push(u8::from(self.stream));
        aad.push(0);
        aad.push(kind as u8);
        aad.push(0);
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.push(u8::from(is_final));
        aad
    }
}

fn request_frame(inner: &[u8], unix_secs: u64, request_nonce: &[u8; 16]) -> Result<Vec<u8>> {
    let inner_len = u32::try_from(inner.len()).context("request body length")?;
    let payload_end = REQUEST_FRAME_HEADER + inner.len();
    let mut frame = vec![0_u8; padded_frame_len(payload_end, REQUEST_PAD_BLOCK)];
    frame[0] = REQUEST_FRAME_VERSION;
    frame[1..9].copy_from_slice(&unix_secs.to_be_bytes());
    frame[9..25].copy_from_slice(request_nonce);
    frame[25..29].copy_from_slice(&inner_len.to_be_bytes());
    frame[REQUEST_FRAME_HEADER..payload_end].copy_from_slice(inner);
    Ok(frame)
}

fn request_aad(reply_key: &[u8; 32], path: &str, model: &str, stream: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(REQUEST_DOMAIN.len() + 40 + path.len() + model.len());
    aad.extend_from_slice(REQUEST_DOMAIN);
    aad.push(SUITE_ED25519);
    aad.extend_from_slice(reply_key);
    aad.push(0);
    aad.extend_from_slice(path.as_bytes());
    aad.push(0);
    aad.extend_from_slice(model.as_bytes());
    aad.push(0);
    aad.push(u8::from(stream));
    aad
}

fn unpad_response_frame(frame: &[u8]) -> Result<&[u8]> {
    ensure!(
        frame.len() >= RESPONSE_FRAME_HEADER,
        "response frame has no length"
    );
    let declared = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    let payload_end = usize::try_from(declared)
        .ok()
        .and_then(|declared| declared.checked_add(RESPONSE_FRAME_HEADER))
        .context("response frame length overflows")?;
    ensure!(
        frame.len() == padded_frame_len(payload_end, RESPONSE_PAD_BLOCK),
        "response frame padding is not the canonical Padme length"
    );
    ensure!(
        frame[payload_end..].iter().all(|byte| *byte == 0),
        "response frame padding is not zero"
    );
    Ok(&frame[RESPONSE_FRAME_HEADER..payload_end])
}

/// The Padme bucket for `len` bytes, rounded up to a multiple of `block`.
#[must_use]
pub fn padded_frame_len(len: usize, block: usize) -> usize {
    let padded = padme_len(len).max(block);
    match padded % block {
        0 => padded,
        remainder => padded.saturating_add(block - remainder),
    }
}

fn padme_len(len: usize) -> usize {
    if len <= 1 {
        return len;
    }
    let exponent = (usize::BITS - 1 - len.leading_zeros()) as usize;
    let mantissa_bits = (usize::BITS - exponent.leading_zeros()) as usize;
    let dropped = exponent.saturating_sub(mantissa_bits);
    if dropped == 0 {
        return len;
    }
    let mask = (1_usize << dropped) - 1;
    len.checked_add(mask)
        .map_or(usize::MAX, |value| value & !mask)
}

pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

fn hkdf(salt: &[u8], secret: &[u8; 32], info: &[&[u8]]) -> Result<[u8; 32]> {
    let mut key = [0_u8; 32];
    Salt::new(HKDF_SHA256, salt)
        .extract(secret)
        .expand(info, HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut key))
        .map_err(|_| anyhow::anyhow!("HKDF-SHA256 expand failed"))?;
    Ok(key)
}

fn xchacha_seal(
    key: &[u8; 32],
    xnonce: &[u8; XNONCE_LEN],
    msg: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).context("XChaCha20-Poly1305 key")?;
    cipher
        .encrypt(&XNonce::from(*xnonce), Payload { msg, aad })
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 seal failed"))
}

fn xchacha_open(key: &[u8; 32], xnonce: &[u8], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).context("XChaCha20-Poly1305 key")?;
    let xnonce = XNonce::try_from(xnonce).context("response frame nonce")?;
    match cipher.decrypt(&xnonce, Payload { msg, aad }) {
        Ok(plaintext) => Ok(plaintext),
        Err(_) => bail!("response frame does not authenticate"),
    }
}

#[cfg(test)]
pub(crate) mod tests;
