#![expect(
    clippy::unwrap_used,
    reason = "test fixtures intentionally fail hard on malformed local values"
)]

use super::*;
use chacha20poly1305::aead::{Aead as _, Payload};
use curve25519_dalek::MontgomeryPoint;
use serde_json::Value;

pub(crate) const PATH: &str = "/v1/chat/completions";
pub(crate) const MODEL: &str = "z-ai/glm-5.3-flash";
pub(crate) const NOW: u64 = 1_765_400_000;

/// The model-proxy side of E2EE v4, written from the inference-proxy source:
/// it opens request envelopes and seals response frames.
pub(crate) struct ModelSide {
    signing: SigningKey,
}

/// What the model side keeps from one opened request to seal its response.
pub(crate) struct OpenedRequest {
    pub(crate) inner: Value,
    shared_secret: [u8; 32],
    reply_key: [u8; 32],
    request_nonce: [u8; 16],
    path: &'static str,
    stream: bool,
    pub(crate) salt: [u8; SALT_LEN],
}

fn outer_fields(outer: &[u8]) -> Result<serde_json::Map<String, Value>> {
    let Value::Object(fields) = serde_json::from_slice(outer)? else {
        anyhow::bail!("outer body is not an object");
    };
    for key in fields.keys() {
        ensure!(
            matches!(key.as_str(), "model" | "encrypted_request" | "stream"),
            "unexpected outer field {key}"
        );
    }
    Ok(fields)
}

impl ModelSide {
    pub(crate) fn new(seed: u8) -> Self {
        Self {
            signing: SigningKey::from_bytes(&[seed; 32]),
        }
    }

    pub(crate) fn key(&self) -> ModelKey {
        ModelKey::from_bytes(self.signing.verifying_key().to_bytes()).unwrap()
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    /// Open an outer envelope the way the proxy does, or explain the refusal.
    pub(crate) fn open(
        &self,
        outer: &[u8],
        path: &'static str,
        reply_key_hex: &str,
        now: u64,
    ) -> Result<OpenedRequest> {
        let fields = outer_fields(outer)?;
        let model = fields["model"].as_str().context("outer model")?;
        let stream = fields
            .get("stream")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let blob = hex::decode(fields["encrypted_request"].as_str().context("ciphertext")?)?;
        let reply_key: [u8; 32] = hex::decode(reply_key_hex)?.try_into().unwrap();
        let aad = request_aad(&reply_key, path, model, stream);
        let (shared_secret, frame) = self.decrypt(&blob, &aad)?;
        ensure!(frame[0] == REQUEST_FRAME_VERSION, "frame version");
        let sent = u64::from_be_bytes(frame[1..9].try_into().unwrap());
        ensure!(now.abs_diff(sent) <= 300, "stale request");
        let request_nonce: [u8; 16] = frame[9..25].try_into().unwrap();
        let len = u32::from_be_bytes(frame[25..29].try_into().unwrap()) as usize;
        let end = REQUEST_FRAME_HEADER + len;
        ensure!(
            frame.len() == padded_frame_len(end, REQUEST_PAD_BLOCK),
            "padding length"
        );
        ensure!(frame[end..].iter().all(|byte| *byte == 0), "padding bytes");
        let inner: Value = serde_json::from_slice(&frame[REQUEST_FRAME_HEADER..end])?;
        ensure!(
            inner["model"].as_str() == Some(model),
            "inner model differs"
        );
        Ok(OpenedRequest {
            inner,
            shared_secret,
            reply_key,
            request_nonce,
            path,
            stream,
            salt: random_bytes(),
        })
    }

    fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
        let ephemeral: [u8; 32] = blob[..32].try_into().unwrap();
        let shared_secret = MontgomeryPoint(ephemeral)
            .mul_clamped(self.signing.to_scalar_bytes())
            .to_bytes();
        let key = hkdf(&[], &shared_secret, &[REQUEST_KEY_INFO])?;
        let cipher = XChaCha20Poly1305::new(&key.into());
        let xnonce = XNonce::try_from(&blob[32..56])?;
        let payload = Payload {
            msg: &blob[56..],
            aad,
        };
        let frame = cipher
            .decrypt(&xnonce, payload)
            .map_err(|_| anyhow::anyhow!("request does not authenticate"))?;
        Ok((shared_secret, frame))
    }

    pub(crate) fn sign(&self, text: &str) -> String {
        use ed25519_dalek::Signer as _;
        hex::encode(self.signing.sign(text.as_bytes()).to_bytes())
    }
}

impl OpenedRequest {
    /// Seal `payload` as frame `seq` of `kind`, as the proxy's `encrypt_frame` does.
    pub(crate) fn seal(
        &self,
        payload: &Value,
        kind: FrameKind,
        seq: u64,
        is_final: bool,
    ) -> String {
        let json = serde_json::to_vec(payload).unwrap();
        let end = RESPONSE_FRAME_HEADER + json.len();
        let mut frame = vec![0_u8; padded_frame_len(end, RESPONSE_PAD_BLOCK)];
        frame[..4].copy_from_slice(&u32::try_from(json.len()).unwrap().to_be_bytes());
        frame[4..end].copy_from_slice(&json);
        let mut info = RESPONSE_KEY_DOMAIN.to_vec();
        info.push(SUITE_ED25519);
        info.extend_from_slice(&self.reply_key);
        info.push(0);
        info.extend_from_slice(&self.request_nonce);
        let key = hkdf(&self.salt, &self.shared_secret, &[&info]).unwrap();
        let mut aad = RESPONSE_DOMAIN.to_vec();
        aad.push(SUITE_ED25519);
        aad.extend_from_slice(&self.reply_key);
        aad.push(0);
        aad.extend_from_slice(&self.request_nonce);
        aad.push(0);
        aad.extend_from_slice(&self.salt);
        aad.push(0);
        aad.extend_from_slice(self.path.as_bytes());
        aad.push(0);
        aad.push(u8::from(self.stream));
        aad.push(0);
        aad.push(kind as u8);
        aad.push(0);
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.push(u8::from(is_final));
        let xnonce: [u8; XNONCE_LEN] = random_bytes();
        let mut blob = self.salt.to_vec();
        blob.extend_from_slice(&xnonce);
        let cipher = XChaCha20Poly1305::new(&key.into());
        let payload = Payload {
            msg: &frame,
            aad: &aad,
        };
        blob.extend(cipher.encrypt(&XNonce::from(xnonce), payload).unwrap());
        hex::encode(blob)
    }
}

fn chat_body() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "model": MODEL,
        "messages": [{"role": "user", "content": "hi"}],
        "stream": true,
    }))
    .unwrap()
}

fn envelope(stream: bool) -> Envelope<'static> {
    Envelope {
        path: PATH,
        model: MODEL,
        stream: Some(stream),
    }
}

#[test]
fn model_opens_the_exact_inner_body_and_its_response_opens() {
    let model = ModelSide::new(7);
    let body = chat_body();
    let sealed = seal(&body, &model.key(), envelope(true), NOW).unwrap();
    let opened = model
        .open(&sealed.body, PATH, &sealed.reply_key_hex, NOW)
        .unwrap();
    assert_eq!(serde_json::to_vec(&opened.inner).unwrap(), body);
    let payload = serde_json::json!({"model": MODEL, "choices": []});
    let frame = opened.seal(&payload, FrameKind::StreamEvent, 0, false);
    let mut opener = sealed.opener;
    let json = opener
        .open(&frame, FrameKind::StreamEvent, 0, false)
        .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(json).unwrap(), payload);
    assert_eq!(opener.salt, Some(opened.salt));
}

#[test]
fn every_request_uses_a_fresh_reply_key_and_ciphertext() {
    let model = ModelSide::new(7);
    let first = seal(&chat_body(), &model.key(), envelope(true), NOW).unwrap();
    let second = seal(&chat_body(), &model.key(), envelope(true), NOW).unwrap();
    assert_ne!(first.reply_key_hex, second.reply_key_hex);
    assert_ne!(first.body, second.body);
}

#[test]
fn another_key_cannot_open_the_request() {
    let sealed = seal(&chat_body(), &ModelSide::new(7).key(), envelope(true), NOW).unwrap();
    assert!(ModelSide::new(8)
        .open(&sealed.body, PATH, &sealed.reply_key_hex, NOW)
        .is_err());
}

#[test]
fn the_aad_binds_the_outer_model_stream_path_and_reply_key() {
    let model = ModelSide::new(7);
    let sealed = seal(&chat_body(), &model.key(), envelope(true), NOW).unwrap();
    let mut outer: Value = serde_json::from_slice(&sealed.body).unwrap();
    outer["model"] = Value::from("z-ai/glm-5.2");
    let swapped = serde_json::to_vec(&outer).unwrap();
    assert!(model
        .open(&swapped, PATH, &sealed.reply_key_hex, NOW)
        .is_err());
    outer["model"] = Value::from(MODEL);
    outer["stream"] = Value::from(false);
    let unstreamed = serde_json::to_vec(&outer).unwrap();
    assert!(model
        .open(&unstreamed, PATH, &sealed.reply_key_hex, NOW)
        .is_err());
    assert!(model
        .open(
            &sealed.body,
            "/v1/images/generations",
            &sealed.reply_key_hex,
            NOW
        )
        .is_err());
    let other_reply = hex::encode([9_u8; 32]);
    assert!(model.open(&sealed.body, PATH, &other_reply, NOW).is_err());
}

#[test]
fn a_tampered_or_misplaced_response_frame_is_rejected() {
    let model = ModelSide::new(7);
    let sealed = seal(&chat_body(), &model.key(), envelope(true), NOW).unwrap();
    let opened = model
        .open(&sealed.body, PATH, &sealed.reply_key_hex, NOW)
        .unwrap();
    let frame = opened.seal(
        &serde_json::json!({"x": 1}),
        FrameKind::StreamEvent,
        3,
        false,
    );
    let mut opener = sealed.opener;
    assert!(opener
        .open(&frame, FrameKind::StreamEvent, 3, false)
        .is_ok());
    assert!(opener
        .open(&frame, FrameKind::StreamEvent, 2, false)
        .is_err());
    assert!(opener.open(&frame, FrameKind::StreamEnd, 3, false).is_err());
    assert!(opener
        .open(&frame, FrameKind::StreamEvent, 3, true)
        .is_err());
    let mut tampered = hex::decode(&frame).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(opener
        .open(&hex::encode(tampered), FrameKind::StreamEvent, 3, false)
        .is_err());
    assert!(opener.open("zz", FrameKind::StreamEvent, 3, false).is_err());
    assert!(opener.open("00", FrameKind::StreamEvent, 3, false).is_err());
}

#[test]
fn a_frame_for_another_request_does_not_open() {
    let model = ModelSide::new(7);
    let first = seal(&chat_body(), &model.key(), envelope(true), NOW).unwrap();
    let second = seal(&chat_body(), &model.key(), envelope(true), NOW).unwrap();
    let opened = model
        .open(&first.body, PATH, &first.reply_key_hex, NOW)
        .unwrap();
    let frame = opened.seal(&serde_json::json!({}), FrameKind::Response, 0, true);
    assert!(second
        .opener
        .open_once(&frame, FrameKind::Response)
        .is_err());
}

#[test]
fn padding_must_be_canonical_and_zero() {
    assert!(unpad_response_frame(&[0, 0, 0, 2, b'{', b'}']).is_err());
    let mut frame = vec![0_u8; 64];
    frame[..6].copy_from_slice(&[0, 0, 0, 2, b'{', b'}']);
    assert_eq!(unpad_response_frame(&frame).unwrap(), 4..6);
    frame[63] = 1;
    assert!(unpad_response_frame(&frame).is_err());
    assert!(unpad_response_frame(&[0, 0]).is_err());
    let oversized = [0xFF_u8; 64];
    assert!(unpad_response_frame(&oversized).is_err());
}

#[test]
fn padme_buckets_match_the_proxy() {
    assert_eq!(padded_frame_len(29 + 2, 256), 256);
    assert_eq!(padded_frame_len(300, 256), 512);
    assert_eq!(padme_len(129), 144);
    assert_eq!(padme_len(1000), 1024);
    assert_eq!(padme_len(1025), 1088);
    assert_eq!(padded_frame_len(4 + 100, 64), 128);
}

#[test]
fn weak_or_invalid_model_keys_are_refused() {
    assert!(ModelKey::from_bytes([0; 32]).is_err());
    let mut identity = [0_u8; 32];
    identity[0] = 1;
    assert!(ModelKey::from_bytes(identity).is_err());
}

#[test]
fn empty_and_oversized_bodies_are_refused() {
    let key = ModelSide::new(7).key();
    assert!(seal(b"", &key, envelope(false), NOW).is_err());
    let huge = vec![b' '; MAX_INNER_BYTES + 1];
    assert!(seal(&huge, &key, envelope(false), NOW).is_err());
}

#[test]
fn the_images_envelope_carries_no_stream_field() {
    let model = ModelSide::new(7);
    let images = Envelope {
        path: "/v1/images/generations",
        model: "black-forest-labs/FLUX.2-klein-4B",
        stream: None,
    };
    let body = br#"{"model":"black-forest-labs/FLUX.2-klein-4B","prompt":"a cat"}"#;
    let sealed = seal(body, &model.key(), images, NOW).unwrap();
    let outer: Value = serde_json::from_slice(&sealed.body).unwrap();
    assert!(outer.get("stream").is_none());
    assert!(model
        .open(
            &sealed.body,
            "/v1/images/generations",
            &sealed.reply_key_hex,
            NOW
        )
        .is_ok());
}

#[test]
fn the_model_x25519_key_is_the_birational_map_of_its_signing_key() {
    let model = ModelSide::new(7);
    let scalar = model.signing_key().to_scalar_bytes();
    let derived = MontgomeryPoint::mul_base_clamped(scalar).to_bytes();
    assert_eq!(derived, model.key().x25519);
}

#[test]
fn stream_frames_cannot_switch_salts() {
    let model = ModelSide::new(7);
    let sealed = seal(&chat_body(), &model.key(), envelope(true), NOW).unwrap();
    let mut opened = model
        .open(&sealed.body, PATH, &sealed.reply_key_hex, NOW)
        .unwrap();
    let mut opener = sealed.opener;
    let first = opened.seal(
        &serde_json::json!({"n": 0}),
        FrameKind::StreamEvent,
        0,
        false,
    );
    opener
        .open(&first, FrameKind::StreamEvent, 0, false)
        .unwrap();
    opened.salt = [3; 16];
    let second = opened.seal(
        &serde_json::json!({"n": 1}),
        FrameKind::StreamEvent,
        1,
        false,
    );
    assert!(opener
        .open(&second, FrameKind::StreamEvent, 1, false)
        .is_err());
}

#[test]
fn the_envelope_is_exactly_model_ciphertext_and_stream() {
    let model = ModelSide::new(7);
    let sealed = seal(&chat_body(), &model.key(), envelope(false), NOW).unwrap();
    let outer: serde_json::Map<String, Value> = serde_json::from_slice(&sealed.body).unwrap();
    let keys: Vec<&str> = outer.keys().map(String::as_str).collect();
    assert_eq!(keys, ["model", "encrypted_request", "stream"]);
    assert_eq!(outer["model"], MODEL);
    assert_eq!(outer["stream"], false);
}

#[test]
fn the_predicted_outer_size_is_the_sealed_size() {
    let key = ModelSide::new(7).key();
    for len in [1, 200, 227, 228, 4_096, 65_537, 1_000_003] {
        let body = vec![b'x'; len];
        for stream in [None, Some(true), Some(false)] {
            let envelope = Envelope {
                stream,
                ..envelope(false)
            };
            let sealed = seal(&body, &key, envelope, NOW).unwrap();
            assert_eq!(
                sealed.body.len(),
                sealed_len(len, envelope),
                "{len} {stream:?}"
            );
        }
    }
}
