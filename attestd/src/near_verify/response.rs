//! Opens E2EE v4 responses and releases only what the model key holder sealed.
//!
//! A complete response must be one `encrypted_response` frame. A stream must
//! be `encrypted_event` frames numbered from zero, all under one salt, then an
//! `encrypted_end` committing to their count. Running usage is stripped from
//! content chunks, and the last content-free usage chunk is held until the
//! authenticated end, so a cut stream never reports billable usage. Outer
//! plaintext (ids, model, usage) is never forwarded; a plaintext payload,
//! an unknown event or an authenticated abort ends the response.

use anyhow::{bail, ensure, Context, Result};
use serde_json::{Map, Value};

use crate::near_verify::e2ee::{FrameKind, ResponseOpener};
use crate::upstream_proxy::{require_billable, usage_total};

const MAX_EVENT_BYTES: usize = 8 * 1024 * 1024;

/// Open a complete response body. Returns the decrypted JSON and its `id`.
///
/// # Errors
///
/// Returns an error when the body is not an authenticated frame for this
/// request, names another model, or a chat answer carries no billable usage.
pub fn open_complete(
    opener: &ResponseOpener,
    body: &[u8],
    model: &str,
    chat: bool,
) -> Result<(Vec<u8>, Option<String>)> {
    let Ok(Value::Object(outer)) = serde_json::from_slice::<Value>(body) else {
        bail!("NEAR response is not a JSON object");
    };
    let frame = outer
        .get("encrypted_response")
        .and_then(Value::as_str)
        .context("NEAR response carries no encrypted_response")?;
    let (json, _salt) = opener.open(frame, FrameKind::Response, 0, true)?;
    let Ok(Value::Object(inner)) = serde_json::from_slice::<Value>(&json) else {
        bail!("decrypted response is not a JSON object");
    };
    require_model(&inner, model)?;
    if chat {
        require_billable(
            inner
                .get("usage")
                .context("decrypted completion has no usage")?,
        )?;
    }
    let id = inner.get("id").and_then(Value::as_str).map(str::to_owned);
    Ok((json, id))
}

pub struct StreamDecryptor {
    opener: ResponseOpener,
    model: &'static str,
    pending: Vec<u8>,
    next_seq: u64,
    salt: Option<[u8; 16]>,
    usage_total: u64,
    held_usage: Option<String>,
    id: Option<String>,
    ended: bool,
}

impl StreamDecryptor {
    #[must_use]
    pub fn new(opener: ResponseOpener, model: &'static str) -> Self {
        Self {
            opener,
            model,
            pending: Vec::new(),
            next_seq: 0,
            salt: None,
            usage_total: 0,
            held_usage: None,
            id: None,
            ended: false,
        }
    }

    /// Consume upstream bytes; return the decrypted SSE bytes they complete.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream must be aborted.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        self.pending.extend_from_slice(bytes);
        let mut output = Vec::new();
        while let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=end).collect();
            let line = std::str::from_utf8(&line).context("upstream event is not UTF-8")?;
            self.relay_event(line.trim_end(), &mut output)?;
        }
        ensure!(
            self.pending.len() <= MAX_EVENT_BYTES,
            "upstream event exceeds {MAX_EVENT_BYTES} bytes"
        );
        Ok(output)
    }

    /// Check the stream ended with the authenticated end frame.
    ///
    /// # Errors
    ///
    /// Returns an error when it did not.
    pub fn finish(&self) -> Result<()> {
        ensure!(
            self.ended,
            "upstream stream ended before the authenticated encrypted_end"
        );
        Ok(())
    }

    /// The decrypted chat completion id, once a chunk named one.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    fn relay_event(&mut self, line: &str, output: &mut Vec<u8>) -> Result<()> {
        let Some(data) = line.strip_prefix("data:").map(str::trim_start) else {
            return Ok(());
        };
        if data == "[DONE]" {
            ensure!(self.ended, "plaintext [DONE] before the authenticated end");
            return Ok(());
        }
        ensure!(!self.ended, "upstream event after the authenticated end");
        let Ok(Value::Object(event)) = serde_json::from_str::<Value>(data) else {
            bail!("upstream event is not a JSON object");
        };
        let sealed = ["encrypted_event", "encrypted_end", "encrypted_abort"]
            .into_iter()
            .filter_map(|field| event.get(field).map(|value| (field, value)))
            .collect::<Vec<_>>();
        let [(field, frame)] = sealed.as_slice() else {
            bail!("upstream event is not exactly one encrypted frame");
        };
        let frame = frame.as_str().context("encrypted frame is not a string")?;
        match *field {
            "encrypted_event" => {
                let payload = self.open(frame, FrameKind::StreamEvent, false)?;
                self.release(&payload, output)
            }
            "encrypted_end" => self.end(frame, output),
            _ => {
                let payload = self.open(frame, FrameKind::StreamAbort, true)?;
                bail!("model aborted the stream: {}", abort_reason(&payload));
            }
        }
    }

    fn open(&mut self, frame: &str, kind: FrameKind, is_final: bool) -> Result<Vec<u8>> {
        let (payload, salt) = self
            .opener
            .open(frame, kind, self.next_seq, is_final)
            .with_context(|| format!("stream frame {}", self.next_seq))?;
        ensure!(
            *self.salt.get_or_insert(salt) == salt,
            "stream frame {} is from another response",
            self.next_seq
        );
        self.next_seq += 1;
        Ok(payload)
    }

    fn end(&mut self, frame: &str, output: &mut Vec<u8>) -> Result<()> {
        let count = self.next_seq;
        let payload = self.open(frame, FrameKind::StreamEnd, true)?;
        let end: Value = serde_json::from_slice(&payload).context("end frame is not JSON")?;
        ensure!(
            end.get("chunk_count").and_then(Value::as_u64) == Some(count),
            "end frame does not commit to the {count} events received"
        );
        let usage = self
            .held_usage
            .take()
            .context("authenticated end without a preceding content-free usage chunk")?;
        emit(output, &usage);
        emit(output, "[DONE]");
        self.ended = true;
        Ok(())
    }

    fn release(&mut self, payload: &[u8], output: &mut Vec<u8>) -> Result<()> {
        let Ok(Value::Object(mut chunk)) = serde_json::from_slice::<Value>(payload) else {
            bail!("decrypted chunk is not a JSON object");
        };
        require_model(&chunk, self.model)?;
        if self.id.is_none() {
            self.id = chunk.get("id").and_then(Value::as_str).map(str::to_owned);
        }
        let usage = chunk.get("usage").filter(|usage| !usage.is_null());
        if let Some(usage) = usage {
            let total = usage_total(usage);
            ensure!(
                total >= self.usage_total,
                "cumulative usage fell from {} to {total}",
                self.usage_total
            );
            self.usage_total = total;
        }
        let content_free = chunk
            .get("choices")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty);
        if let (Some(usage), true) = (usage, content_free) {
            require_billable(usage)?;
            self.held_usage = Some(Value::Object(chunk).to_string());
            return Ok(());
        }
        self.held_usage = None;
        chunk.remove("usage");
        emit(output, &Value::Object(chunk).to_string());
        Ok(())
    }
}

fn require_model(inner: &Map<String, Value>, model: &str) -> Result<()> {
    if let Some(named) = inner.get("model") {
        ensure!(
            named.as_str() == Some(model),
            "decrypted response names model {named}, expected {model}"
        );
    }
    Ok(())
}

fn abort_reason(payload: &[u8]) -> String {
    serde_json::from_slice::<Value>(payload)
        .ok()
        .and_then(|abort| {
            abort
                .pointer("/error/type")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "unspecified".to_owned())
}

fn emit(output: &mut Vec<u8>, data: &str) {
    output.extend_from_slice(b"data: ");
    output.extend_from_slice(data.as_bytes());
    output.extend_from_slice(b"\n\n");
}

#[cfg(test)]
pub(crate) mod tests;
