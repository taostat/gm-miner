//! NEAR E2EE v4 wire crypto, client side.
//!
//! The whole buyer body travels as one Padme-padded frame sealed with
//! X25519 + HKDF-SHA256 + XChaCha20-Poly1305 to the attested model key; its
//! AAD binds the reply key, endpoint path, outer model and stream flag. Every
//! response frame is sealed under a key derived from that request's X25519
//! secret and a per-response salt, and its AAD binds the request nonce, frame
//! kind, sequence number and finality. Matches `nearai/inference-proxy`
//! e5fc15a `src/encryption_v4.rs` and `src/encryption.rs` (`nacl_v2`).

use std::ops::Range;

use anyhow::{ensure, Context, Result};
use axum::body::Bytes;
use chacha20poly1305::aead::{AeadInOut as _, KeyInit as _};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{SigningKey, VerifyingKey};
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::rand::SystemRandom;

use crate::tee_evidence::random_bytes;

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
const EPHEMERAL_LEN: usize = 32;
const OUTER_MODEL_PREFIX: &[u8] = b"{\"model\":";
const OUTER_ENCRYPTED_PREFIX: &[u8] = b",\"encrypted_request\":\"";
const OUTER_ENCRYPTED_END: &[u8] = b"\"";
const OUTER_STREAM_TRUE: &[u8] = b",\"stream\":true";
const OUTER_STREAM_FALSE: &[u8] = b",\"stream\":false";
const OUTER_END: &[u8] = b"}";
/// The largest inner body the model proxy decrypts.
pub const MAX_INNER_BYTES: usize = 32 * 1024 * 1024;
/// The gateway's body limit for chat and image generation routes.
pub const MAX_OUTER_BYTES: usize = 25 * 1024 * 1024;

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

/// What the request's sender holds to open the response. The response key
/// depends on the response salt, so it is derived once per salt and reused.
pub struct ResponseOpener {
    shared_secret: [u8; 32],
    key_info: Vec<u8>,
    aad: Vec<u8>,
    aad_prefix: usize,
    path: &'static str,
    stream: bool,
    cipher: CachedCipher,
    salt: Option<[u8; SALT_LEN]>,
    buffer: Vec<u8>,
}

/// A sealed request: the outer JSON body, the reply key to announce, and the
/// opener for its response.
pub struct SealedRequest {
    pub body: Bytes,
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
    let stream = envelope.stream.unwrap_or(false);
    let aad = request_aad(&reply_key, envelope.path, envelope.model, stream);
    let (ephemeral_public, shared_secret) = agree(model_key)?;
    let key = hkdf(&[], &shared_secret, &[REQUEST_KEY_INFO])?;
    let xnonce: [u8; XNONCE_LEN] = random_bytes();
    let mut frame = request_frame(inner, unix_secs, &request_nonce)?;
    let tag = XChaCha20Poly1305::new(&key.into())
        .encrypt_inout_detached(&XNonce::from(xnonce), &aad, frame.as_mut_slice().into())
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 seal failed"))?;
    let body = outer_envelope(envelope, &[&ephemeral_public, &xnonce, &frame, &tag])?;
    Ok(SealedRequest {
        body,
        reply_key_hex: hex::encode(reply_key),
        opener: ResponseOpener::new(
            shared_secret,
            &reply_key,
            &request_nonce,
            envelope.path,
            stream,
        ),
    })
}

fn agree(model_key: &ModelKey) -> Result<([u8; EPHEMERAL_LEN], [u8; 32])> {
    let ephemeral = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("generate X25519 key"))?;
    let ephemeral_public: [u8; EPHEMERAL_LEN] = ephemeral
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("derive X25519 public key"))?
        .as_ref()
        .try_into()
        .context("X25519 public key is not 32 bytes")?;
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
    Ok((ephemeral_public, shared_secret))
}

/// The exact size of the outer body [`seal`] builds for `inner_len` bytes.
#[must_use]
pub fn sealed_len(inner_len: usize, envelope: Envelope<'_>) -> usize {
    let frame = padded_frame_len(
        REQUEST_FRAME_HEADER.saturating_add(inner_len),
        REQUEST_PAD_BLOCK,
    );
    let blob = (EPHEMERAL_LEN + XNONCE_LEN + TAG_LEN).saturating_add(frame);
    let model = serde_json::to_string(envelope.model).map_or(usize::MAX, |model| model.len());
    let stream = match envelope.stream {
        None => 0,
        Some(true) => OUTER_STREAM_TRUE.len(),
        Some(false) => OUTER_STREAM_FALSE.len(),
    };
    let fixed = OUTER_MODEL_PREFIX.len()
        + OUTER_ENCRYPTED_PREFIX.len()
        + OUTER_ENCRYPTED_END.len()
        + OUTER_END.len()
        + stream;
    blob.saturating_mul(2)
        .saturating_add(model)
        .saturating_add(fixed)
}

/// `{"model":…,"encrypted_request":"<hex blob>"[,"stream":…]}`, written into one
/// buffer sized up front.
fn outer_envelope(envelope: Envelope<'_>, blob: &[&[u8]]) -> Result<Bytes> {
    let blob_len: usize = blob.iter().map(|part| part.len()).sum();
    let mut body = Vec::with_capacity(2 * blob_len + envelope.model.len() + 64);
    body.extend_from_slice(OUTER_MODEL_PREFIX);
    serde_json::to_writer(&mut body, envelope.model).context("encode outer model")?;
    body.extend_from_slice(OUTER_ENCRYPTED_PREFIX);
    for part in blob {
        let start = body.len();
        body.resize(start + 2 * part.len(), 0);
        hex::encode_to_slice(part, &mut body[start..]).context("hex-encode request")?;
    }
    body.extend_from_slice(OUTER_ENCRYPTED_END);
    if let Some(stream) = envelope.stream {
        body.extend_from_slice(if stream {
            OUTER_STREAM_TRUE
        } else {
            OUTER_STREAM_FALSE
        });
    }
    body.extend_from_slice(OUTER_END);
    Ok(Bytes::from(body))
}

impl ResponseOpener {
    fn new(
        shared_secret: [u8; 32],
        reply_key: &[u8; 32],
        request_nonce: &[u8; 16],
        path: &'static str,
        stream: bool,
    ) -> Self {
        let mut key_info = Vec::with_capacity(RESPONSE_KEY_DOMAIN.len() + 50);
        key_info.extend_from_slice(RESPONSE_KEY_DOMAIN);
        key_info.push(SUITE_ED25519);
        key_info.extend_from_slice(reply_key);
        key_info.push(0);
        key_info.extend_from_slice(request_nonce);
        let mut aad = Vec::with_capacity(RESPONSE_DOMAIN.len() + 100 + path.len());
        aad.extend_from_slice(RESPONSE_DOMAIN);
        aad.push(SUITE_ED25519);
        aad.extend_from_slice(reply_key);
        aad.push(0);
        aad.extend_from_slice(request_nonce);
        aad.push(0);
        let aad_prefix = aad.len();
        Self {
            shared_secret,
            key_info,
            aad,
            aad_prefix,
            path,
            stream,
            cipher: None,
            salt: None,
            buffer: Vec::new(),
        }
    }

    /// Open one hex response frame expected at `seq` with `kind`.
    ///
    /// # Errors
    ///
    /// Returns an error when the frame does not authenticate as exactly that
    /// frame of this request's response, or its padding is not canonical.
    pub fn open(
        &mut self,
        hex_frame: &str,
        kind: FrameKind,
        seq: u64,
        is_final: bool,
    ) -> Result<&[u8]> {
        let payload = self.open_range(hex_frame, kind, seq, is_final)?;
        Ok(&self.buffer[payload])
    }

    /// [`Self::open`] for a single-frame response, keeping the decrypted
    /// bytes in place.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn open_once(mut self, hex_frame: &str, kind: FrameKind) -> Result<Bytes> {
        let payload = self.open_range(hex_frame, kind, 0, true)?;
        Ok(Bytes::from(self.buffer).slice(payload))
    }

    fn decode_frame(&mut self, hex_frame: &str) -> Result<()> {
        ensure!(
            hex_frame.len().is_multiple_of(2)
                && hex_frame.len() / 2 >= SALT_LEN + XNONCE_LEN + TAG_LEN,
            "response frame is too short or not whole bytes"
        );
        self.buffer.resize(hex_frame.len() / 2, 0);
        hex::decode_to_slice(hex_frame, &mut self.buffer).context("response frame is not hex")?;
        Ok(())
    }

    fn open_range(
        &mut self,
        hex_frame: &str,
        kind: FrameKind,
        seq: u64,
        is_final: bool,
    ) -> Result<Range<usize>> {
        self.decode_frame(hex_frame)?;
        let (salt, rest) = self.buffer.split_at_mut(SALT_LEN);
        let salt: [u8; SALT_LEN] = (&*salt).try_into().context("response salt")?;
        ensure!(
            self.salt.is_none_or(|expected| expected == salt),
            "response frame is from another response"
        );
        let (xnonce, rest) = rest.split_at_mut(XNONCE_LEN);
        let xnonce = XNonce::try_from(&*xnonce).context("response frame nonce")?;
        let (ciphertext, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
        let tag = Tag::try_from(&*tag).context("response frame tag")?;
        self.aad.truncate(self.aad_prefix);
        self.aad.extend_from_slice(&salt);
        self.aad.push(0);
        self.aad.extend_from_slice(self.path.as_bytes());
        self.aad.push(0);
        self.aad.push(u8::from(self.stream));
        self.aad.push(0);
        self.aad.push(kind as u8);
        self.aad.push(0);
        self.aad.extend_from_slice(&seq.to_be_bytes());
        self.aad.push(u8::from(is_final));
        let cipher = response_cipher(&mut self.cipher, salt, &self.shared_secret, &self.key_info)?;
        cipher
            .decrypt_inout_detached(&xnonce, &self.aad, ciphertext.into(), &tag)
            .map_err(|_| anyhow::anyhow!("response frame does not authenticate"))?;
        let start = SALT_LEN + XNONCE_LEN;
        let payload = unpad_response_frame(&self.buffer[start..self.buffer.len() - TAG_LEN])?;
        self.salt.get_or_insert(salt);
        Ok(start + payload.start..start + payload.end)
    }
}

type CachedCipher = Option<([u8; SALT_LEN], XChaCha20Poly1305)>;

fn response_cipher<'a>(
    cached_cipher: &'a mut CachedCipher,
    salt: [u8; SALT_LEN],
    secret: &[u8; 32],
    key_info: &[u8],
) -> Result<&'a XChaCha20Poly1305> {
    if cached_cipher
        .as_ref()
        .is_none_or(|(cached, _)| *cached != salt)
    {
        let key = hkdf(&salt, secret, &[key_info])?;
        *cached_cipher = Some((salt, XChaCha20Poly1305::new(&key.into())));
    }
    cached_cipher
        .as_ref()
        .map(|(_, cipher)| cipher)
        .context("missing response cipher")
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

fn unpad_response_frame(frame: &[u8]) -> Result<Range<usize>> {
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
    Ok(RESPONSE_FRAME_HEADER..payload_end)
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

fn hkdf(salt: &[u8], secret: &[u8; 32], info: &[&[u8]]) -> Result<[u8; 32]> {
    let mut key = [0_u8; 32];
    Salt::new(HKDF_SHA256, salt)
        .extract(secret)
        .expand(info, HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut key))
        .map_err(|_| anyhow::anyhow!("HKDF-SHA256 expand failed"))?;
    Ok(key)
}

#[cfg(test)]
pub(crate) mod tests;
