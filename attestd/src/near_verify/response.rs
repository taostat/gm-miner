//! Opens E2EE v4 responses and releases only what the model key holder sealed.
//!
//! A complete response must be one `encrypted_response` frame. A stream must
//! be `encrypted_event` frames numbered from zero, all under one salt, then an
//! `encrypted_end` committing to their count. Running usage is stripped from
//! content chunks, and the latest final usage is held until the authenticated
//! end, so a cut stream never reports billable usage. Outer
//! plaintext (ids, model, usage) is never forwarded; a plaintext payload,
//! an unknown event or an authenticated abort ends the response.

use std::borrow::Cow;
use std::collections::HashMap;

use anyhow::{bail, ensure, Context, Result};
use axum::body::Bytes;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use crate::near_verify::e2ee::{FrameKind, ResponseOpener};
use crate::usage::{require_billable, usage_total};

const MAX_EVENT_BYTES: usize = 8 * 1024 * 1024;

/// The fields of a decrypted answer or chunk that are checked; the rest
/// passes through untouched.
#[derive(Deserialize)]
struct Checked {
    #[serde(default, deserialize_with = "present")]
    model: Option<Value>,
    id: Option<String>,
    usage: Option<Value>,
    choices: Option<Vec<Choice>>,
}

#[derive(Deserialize)]
struct Choice {
    #[serde(default)]
    index: u64,
    #[serde(default)]
    delta: serde_json::Map<String, Value>,
}

impl Choice {
    // The agent loop reports a web-search result, or ends at its iteration
    // limit, after the final usage chunk without generating tokens.
    fn generates(&self) -> bool {
        self.delta.keys().any(|key| key != "nearai_tool_result")
    }
}

#[derive(Deserialize)]
struct OuterResponse<'a> {
    #[serde(borrow)]
    encrypted_response: Option<&'a str>,
}

#[derive(Deserialize)]
struct OuterEvent<'a> {
    #[serde(borrow, rename = "encrypted_event")]
    event: Option<&'a str>,
    #[serde(borrow, rename = "encrypted_end")]
    end: Option<&'a str>,
    #[serde(borrow, rename = "encrypted_abort")]
    abort: Option<&'a str>,
}

// A present `"model": null` must fail the model check, not read as absent.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// Decode a JSON object; serde would also accept an array for a struct.
fn object<'a, T: Deserialize<'a>>(bytes: &'a [u8], what: &str) -> Result<T> {
    ensure!(
        bytes.trim_ascii_start().first() == Some(&b'{'),
        "{what} is not a JSON object"
    );
    serde_json::from_slice(bytes).with_context(|| format!("{what} is not a valid JSON object"))
}

/// Open a complete response body. Returns the decrypted JSON and its `id`.
///
/// # Errors
///
/// Returns an error when the body is not an authenticated frame for this
/// request, names another model, or a chat answer carries no billable usage.
pub fn open_complete(
    opener: ResponseOpener,
    body: &[u8],
    model: &str,
    chat: bool,
) -> Result<(Bytes, Option<String>)> {
    let outer: OuterResponse<'_> = object(body, "NEAR response")?;
    let frame = outer
        .encrypted_response
        .context("NEAR response carries no encrypted_response")?;
    let json = opener.open_once(frame, FrameKind::Response)?;
    let inner: Checked = object(&json, "decrypted response")?;
    require_model(inner.model.as_ref(), model)?;
    if chat {
        require_billable(
            inner
                .usage
                .as_ref()
                .context("decrypted completion has no usage")?,
        )?;
    }
    Ok((json, inner.id))
}

pub struct StreamDecryptor {
    opener: ResponseOpener,
    pending: Vec<u8>,
    scanned: usize,
    next_seq: u64,
    salt: Option<[u8; 16]>,
    relay: Relay,
    ended: bool,
    /// A failure held back until the output decrypted before it is released.
    failure: Option<anyhow::Error>,
}

/// What the decrypted chunks have shown so far.
struct Relay {
    model: &'static str,
    /// Running usage per choice index; `None` is the aggregate over choices.
    usage_totals: HashMap<Option<u64>, u64>,
    several_choices: bool,
    held_usage: Option<Vec<u8>>,
    id: Option<String>,
}

impl StreamDecryptor {
    #[must_use]
    pub fn new(opener: ResponseOpener, model: &'static str) -> Self {
        Self {
            opener,
            pending: Vec::new(),
            scanned: 0,
            next_seq: 0,
            salt: None,
            relay: Relay {
                model,
                usage_totals: HashMap::new(),
                several_choices: false,
                held_usage: None,
                id: None,
            },
            ended: false,
            failure: None,
        }
    }

    /// Consume upstream bytes; return the decrypted SSE bytes they complete.
    ///
    /// Output decrypted before a failing event in the same bytes is returned
    /// first and the failure held for [`Self::take_failure`] or the next call,
    /// so how the bytes were split across reads never changes what is released.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream must be aborted.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        if let Some(failure) = self.failure.take() {
            return Err(failure);
        }
        let mut output = Vec::new();
        match self.relay_bytes(bytes, &mut output) {
            Ok(()) => Ok(output),
            Err(failure) if output.is_empty() => Err(failure),
            Err(failure) => {
                self.failure = Some(failure);
                Ok(output)
            }
        }
    }

    /// The failure held back by [`Self::feed`] behind output it returned.
    pub fn take_failure(&mut self) -> Option<anyhow::Error> {
        self.failure.take()
    }

    fn relay_bytes(&mut self, bytes: &[u8], output: &mut Vec<u8>) -> Result<()> {
        let mut pending = std::mem::take(&mut self.pending);
        pending.extend_from_slice(bytes);
        let mut start = 0;
        let mut scan = self.scanned;
        while let Some(offset) = pending[scan..].iter().position(|byte| *byte == b'\n') {
            let end = scan + offset;
            ensure!(
                end - start <= MAX_EVENT_BYTES,
                "upstream event exceeds {MAX_EVENT_BYTES} bytes"
            );
            let line =
                std::str::from_utf8(&pending[start..end]).context("upstream event is not UTF-8")?;
            self.relay_event(line.trim_end(), output)?;
            start = end + 1;
            scan = start;
        }
        pending.drain(..start);
        ensure!(
            pending.len() <= MAX_EVENT_BYTES,
            "upstream event exceeds {MAX_EVENT_BYTES} bytes"
        );
        self.scanned = pending.len();
        self.pending = pending;
        Ok(())
    }

    /// Whether the authenticated end frame has been accepted.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// The decrypted completion id, if a chunk named one.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.relay.id.as_deref()
    }

    /// Check the stream ended with the authenticated end frame.
    ///
    /// # Errors
    ///
    /// Returns an error when it did not, or the failure [`Self::feed`] held.
    pub fn finish(&mut self) -> Result<()> {
        if let Some(failure) = self.failure.take() {
            return Err(failure);
        }
        ensure!(
            self.ended,
            "upstream stream ended before the authenticated encrypted_end"
        );
        Ok(())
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
        let event: OuterEvent<'_> = object(data.as_bytes(), "upstream event")?;
        let (frame, kind, is_final) = match (event.event, event.end, event.abort) {
            (Some(frame), None, None) => (frame, FrameKind::StreamEvent, false),
            (None, Some(frame), None) => (frame, FrameKind::StreamEnd, true),
            (None, None, Some(frame)) => (frame, FrameKind::StreamAbort, true),
            _ => bail!("upstream event is not exactly one encrypted frame"),
        };
        let count = self.next_seq;
        let (payload, salt) = self
            .opener
            .open(frame, kind, count, is_final)
            .with_context(|| format!("stream frame {count}"))?;
        ensure!(
            *self.salt.get_or_insert(salt) == salt,
            "stream frame {count} is from another response"
        );
        self.next_seq += 1;
        match kind {
            FrameKind::StreamEvent => self.relay.release(payload, output),
            FrameKind::StreamEnd => {
                self.relay.end(payload, count, output)?;
                self.ended = true;
                Ok(())
            }
            FrameKind::StreamAbort | FrameKind::Response => Err(ModelAbort::read(payload).into()),
        }
    }
}

impl Relay {
    fn end(&mut self, payload: &[u8], count: u64, output: &mut Vec<u8>) -> Result<()> {
        let end: Value = serde_json::from_slice(payload).context("end frame is not JSON")?;
        ensure!(
            end.get("chunk_count").and_then(Value::as_u64) == Some(count),
            "end frame does not commit to the {count} events received"
        );
        let usage = self
            .held_usage
            .take()
            .context("authenticated end without final usage")?;
        emit(output, &usage)?;
        emit(output, b"[DONE]")
    }

    fn release(&mut self, payload: &[u8], output: &mut Vec<u8>) -> Result<()> {
        let chunk: Checked = object(payload, "decrypted chunk")?;
        require_model(chunk.model.as_ref(), self.model)?;
        if self.id.is_none() {
            self.id = chunk.id;
        }
        let choices = chunk.choices.as_deref();
        self.several_choices |= choices.is_some_and(|choices| choices.iter().any(|c| c.index != 0));
        if let Some(usage) = &chunk.usage {
            // vLLM and SGLang report continuous usage per choice index.
            let lane = match choices {
                Some([choice]) => Some(choice.index),
                _ => None,
            };
            self.require_rising(lane, usage)?;
        }
        let content_free = choices.is_some_and(<[Choice]>::is_empty);
        if let (Some(usage), true) = (&chunk.usage, content_free) {
            require_billable(usage)?;
            self.held_usage = Some(payload.to_vec());
            return Ok(());
        }
        let generates = choices.is_none_or(|choices| choices.iter().any(Choice::generates));
        if generates || chunk.usage.is_some() {
            self.held_usage = None;
        }
        if chunk.usage.is_none() {
            return emit(output, payload);
        }
        let Value::Object(mut fields) = serde_json::from_slice(payload)? else {
            bail!("decrypted chunk is not a JSON object");
        };
        let usage = fields.remove("usage").unwrap_or_default();
        emit(output, &serde_json::to_vec(&fields)?)?;
        // One choice's usage is the whole answer's; with several, only the
        // aggregate usage chunk is.
        if !self.several_choices {
            require_billable(&usage)?;
            fields.insert("choices".to_owned(), Value::Array(Vec::new()));
            fields.insert("usage".to_owned(), usage);
            self.held_usage = Some(serde_json::to_vec(&fields)?);
        }
        Ok(())
    }

    fn require_rising(&mut self, lane: Option<u64>, usage: &Value) -> Result<()> {
        let total = usage_total(usage);
        let previous = self.usage_totals.entry(lane).or_default();
        ensure!(
            total >= *previous,
            "cumulative usage fell from {previous} to {total}"
        );
        *previous = total;
        Ok(())
    }
}

fn require_model(named: Option<&Value>, model: &str) -> Result<()> {
    if let Some(named) = named {
        ensure!(
            named.as_str() == Some(model),
            "decrypted response names model {named}, expected {model}"
        );
    }
    Ok(())
}

/// The model's authenticated abort: NEAR's protocol error type and the HTTP
/// status the failure carried, if any.
#[derive(Debug, thiserror::Error)]
#[error("model aborted the stream: {kind}")]
pub struct ModelAbort {
    pub kind: String,
    pub code: Option<u16>,
}

impl ModelAbort {
    fn read(payload: &[u8]) -> Self {
        let abort = serde_json::from_slice::<Value>(payload).unwrap_or_default();
        let kind = abort.pointer("/error/type").and_then(Value::as_str);
        let code = abort.pointer("/error/code").and_then(Value::as_u64);
        Self {
            kind: kind.unwrap_or("unspecified").to_owned(),
            code: code.and_then(|code| u16::try_from(code).ok()),
        }
    }
}

/// Write one SSE `data:` event. JSON whitespace may include line breaks,
/// which would split the event, so such payloads are re-encoded compactly.
fn emit(output: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let data: Cow<'_, [u8]> = if data.iter().any(|byte| *byte == b'\n' || *byte == b'\r') {
        Cow::Owned(serde_json::to_vec(&serde_json::from_slice::<
            Map<String, Value>,
        >(data)?)?)
    } else {
        Cow::Borrowed(data)
    };
    output.extend_from_slice(b"data: ");
    output.extend_from_slice(&data);
    output.extend_from_slice(b"\n\n");
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
