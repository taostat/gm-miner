//! Opens E2EE v4 responses and releases only what the model key holder sealed.
//!
//! A complete response must be one `encrypted_response` frame. A stream must
//! be `encrypted_event` frames numbered from zero, all under one salt, then an
//! `encrypted_end` committing to their count. Running usage is stripped from
//! content chunks, and the latest final usage is held until the authenticated
//! end. A model abort terminates the stream.

use std::borrow::Cow;
use std::collections::HashMap;

use anyhow::{bail, ensure, Context, Result};
use axum::body::Bytes;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use crate::near_verify::e2ee::{FrameKind, ResponseOpener};
use crate::usage::{require_billable, Counts};

const MAX_EVENT_BYTES: usize = 8 * 1024 * 1024;

/// The fields of a decrypted answer or chunk that are checked; the rest
/// passes through untouched.
#[derive(Deserialize)]
struct Checked {
    #[serde(default, deserialize_with = "present")]
    model: Option<Value>,
    id: Option<String>,
    usage: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    error: Option<Value>,
    choices: Option<Vec<Choice>>,
}

#[derive(Deserialize)]
struct Choice {
    #[serde(default)]
    index: u64,
    finish_reason: Option<String>,
    #[serde(default)]
    delta: serde_json::Map<String, Value>,
}

impl Checked {
    fn parse(payload: &[u8], what: &str, model: &str) -> Result<Self> {
        let chunk: Self = object(payload, what)?;
        require_model(chunk.model.as_ref(), model)?;
        let failed = chunk
            .choices
            .iter()
            .flatten()
            .any(|choice| matches!(choice.finish_reason.as_deref(), Some("error" | "abort")));
        ensure!(
            chunk.error.as_ref().is_none_or(Value::is_null) && !failed,
            "model returned an error"
        );
        Ok(chunk)
    }

    fn multiple_choices(&self) -> bool {
        self.choices
            .as_deref()
            .is_some_and(|rows| rows.len() > 1 || rows.iter().any(|c| c.index != 0))
    }
}

impl Choice {
    // The agent loop reports a web-search result, or ends at its iteration
    // limit, after the final usage chunk without generating tokens.
    fn generates(&self) -> bool {
        self.delta.iter().any(|(key, value)| match key.as_str() {
            "nearai_tool_result" => false,
            "content" if self.finish_reason.as_deref() == Some("stop") => {
                !value.is_null() && value.as_str() != Some("")
            }
            _ => true,
        })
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

// Keep an explicit null distinct from an omitted field.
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

fn chat_usage(usage: &Value) -> Result<Counts> {
    let counts = require_billable(usage)?;
    if let Some(cached) = usage
        .pointer("/prompt_tokens_details/cached_tokens")
        .filter(|v| !v.is_null())
    {
        ensure!(
            cached.as_u64().is_some_and(|n| n <= counts.prompt),
            "cached_tokens must be an integer within prompt_tokens"
        );
    }
    Ok(counts)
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
    let inner = Checked::parse(&json, "decrypted response", model)?;
    if chat {
        chat_usage(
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
    relay: Relay,
    ended: bool,
}

/// What the decrypted chunks have shown so far.
struct Relay {
    model: &'static str,
    counts: HashMap<u64, Counts>,
    aggregate: Option<Counts>,
    several_choices: bool,
    held_usage: Option<Vec<u8>>,
    id: Option<String>,
}

impl Counts {
    fn covers(self, earlier: Self) -> Result<()> {
        ensure!(
            self.prompt >= earlier.prompt && self.completion >= earlier.completion,
            "cumulative usage fell"
        );
        Ok(())
    }
}

impl StreamDecryptor {
    #[must_use]
    pub fn new(opener: ResponseOpener, model: &'static str) -> Self {
        Self {
            opener,
            pending: Vec::new(),
            scanned: 0,
            next_seq: 0,
            relay: Relay {
                model,
                counts: HashMap::new(),
                aggregate: None,
                several_choices: false,
                held_usage: None,
                id: None,
            },
            ended: false,
        }
    }

    /// Consume upstream bytes; return the decrypted SSE bytes they complete.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream must be aborted.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        let mut pending = std::mem::take(&mut self.pending);
        pending.extend_from_slice(bytes);
        let mut output = Vec::new();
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
            self.relay_event(line.trim_end(), &mut output)?;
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
        Ok(output)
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
    /// Returns an error when it did not.
    pub fn finish(&self) -> Result<()> {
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
        let (frame, kind, is_final) = encrypted_frame(data)?;
        let count = self.next_seq;
        let payload = self
            .opener
            .open(frame, kind, count, is_final)
            .with_context(|| format!("stream frame {count}"))?;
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

fn encrypted_frame(data: &str) -> Result<(&str, FrameKind, bool)> {
    let event: OuterEvent<'_> = object(data.as_bytes(), "upstream event")?;
    Ok(match (event.event, event.end, event.abort) {
        (Some(frame), None, None) => (frame, FrameKind::StreamEvent, false),
        (None, Some(frame), None) => (frame, FrameKind::StreamEnd, true),
        (None, None, Some(frame)) => (frame, FrameKind::StreamAbort, true),
        _ => bail!("upstream event is not exactly one encrypted frame"),
    })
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
        let chunk = Checked::parse(payload, "decrypted chunk", self.model)?;
        // GM reserves the SSE error field for terminal failures.
        let cleaned;
        let payload = if chunk.error.is_some() {
            let mut fields: Map<String, Value> = serde_json::from_slice(payload)?;
            fields.remove("error");
            cleaned = serde_json::to_vec(&fields)?;
            cleaned.as_slice()
        } else {
            payload
        };
        if chunk.multiple_choices() && !self.several_choices {
            self.several_choices = true;
            self.held_usage = None;
        }
        if self.id.is_none() {
            self.id = chunk.id;
        }
        let choices = chunk.choices.as_deref();
        match chunk.usage {
            Some(usage) => self.release_counted(payload, choices, usage, output),
            None => self.release_uncounted(payload, choices, output),
        }
    }

    fn release_uncounted(
        &mut self,
        payload: &[u8],
        choices: Option<&[Choice]>,
        output: &mut Vec<u8>,
    ) -> Result<()> {
        if choices.is_none_or(|rows| rows.iter().any(Choice::generates)) {
            self.held_usage = None;
        }
        emit(output, payload)
    }

    fn release_counted(
        &mut self,
        payload: &[u8],
        choices: Option<&[Choice]>,
        usage: Value,
        output: &mut Vec<u8>,
    ) -> Result<()> {
        let counts = chat_usage(&usage)?;
        if let Some([]) = choices {
            self.aggregate_usage(counts)?;
            self.held_usage = Some(payload.to_vec());
            return Ok(());
        }
        self.held_usage = None;
        let finished = self.record_running(choices, counts)?;
        self.emit_delta(
            payload,
            output,
            (finished && !self.several_choices).then_some((counts, usage)),
        )
    }

    fn emit_delta(
        &mut self,
        payload: &[u8],
        output: &mut Vec<u8>,
        terminal: Option<(Counts, Value)>,
    ) -> Result<()> {
        let mut fields: Map<String, Value> = serde_json::from_slice(payload)?;
        fields.remove("usage");
        emit(output, &serde_json::to_vec(&fields)?)?;
        if let Some((counts, usage)) = terminal {
            self.aggregate_usage(counts)?;
            fields.insert("choices".to_owned(), Value::Array(Vec::new()));
            fields.insert("usage".to_owned(), usage);
            self.held_usage = Some(serde_json::to_vec(&fields)?);
        }
        Ok(())
    }

    fn record_running(&mut self, choices: Option<&[Choice]>, counts: Counts) -> Result<bool> {
        let Some([choice]) = choices else {
            self.aggregate_usage(counts)?;
            return Ok(false);
        };
        let previous = self.counts.entry(choice.index).or_default();
        counts.covers(*previous)?;
        *previous = counts;
        Ok(choice
            .finish_reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty()))
    }

    fn aggregate_usage(&mut self, counts: Counts) -> Result<()> {
        // Choices share the prompt and generate disjoint completion tokens.
        let mut minimum = Counts::default();
        for lane in self.counts.values() {
            minimum.prompt = minimum.prompt.max(lane.prompt);
            minimum.completion = minimum
                .completion
                .checked_add(lane.completion)
                .context("choice token sum overflow")?;
        }
        counts.covers(minimum)?;
        counts.covers(self.aggregate.unwrap_or_default())?;
        self.aggregate = Some(counts);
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
