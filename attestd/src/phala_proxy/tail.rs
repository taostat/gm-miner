//! Holds back what a chat completion stream is billed on until its receipt
//! verifies.
//!
//! Content chunks pass through as they arrive, with any running `usage`
//! removed. The content-free usage frame and `[DONE]` are held; once the
//! upstream has ended, [`Tail::finish`] returns the SHA-256 of every byte
//! received and the held frames, which the caller releases only after the
//! receipt for that digest verifies.

use anyhow::{bail, ensure, Context as _, Result};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::sse::{emit, MAX_LINE_BYTES};
use crate::strict_json::parse_unique_json;
use crate::usage::require_billable;

#[derive(Default)]
pub struct Tail {
    digest: Sha256,
    pending: Vec<u8>,
    /// The latest content-free usage frame.
    held_usage: Option<String>,
    done: bool,
}

/// A stream that ended with a usage frame and `[DONE]`.
pub struct Ended {
    /// SHA-256 of the complete upstream body.
    pub response_sha256: [u8; 32],
    /// The usage frame and `[DONE]`, to release once verified.
    pub held: Vec<u8>,
}

impl Tail {
    /// Consume upstream bytes; return the SSE bytes that may pass now.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream must be aborted.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        self.digest.update(bytes);
        let scanned = self.pending.len();
        self.pending.extend_from_slice(bytes);
        let mut output = Vec::new();
        let mut start = 0;
        let mut search = scanned;
        while let Some(offset) = self.pending[search..]
            .iter()
            .position(|byte| *byte == b'\n')
        {
            let end = search + offset;
            ensure!(
                end - start <= MAX_LINE_BYTES,
                "upstream event exceeds {MAX_LINE_BYTES} bytes"
            );
            let line = std::str::from_utf8(&self.pending[start..end])
                .context("upstream event is not UTF-8")?
                .trim_end()
                .to_owned();
            self.event(&line, &mut output)?;
            start = end + 1;
            search = start;
        }
        self.pending.drain(..start);
        ensure!(
            self.pending.len() <= MAX_LINE_BYTES,
            "upstream event exceeds {MAX_LINE_BYTES} bytes"
        );
        Ok(output)
    }

    /// The digest and held frames of a stream that ended after `[DONE]`.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream ended early or without usage.
    pub fn finish(self) -> Result<Ended> {
        ensure!(self.done, "upstream stream ended before [DONE]");
        ensure!(
            self.pending.iter().all(u8::is_ascii_whitespace),
            "upstream stream ended inside an event"
        );
        let usage = self
            .held_usage
            .context("upstream [DONE] without a preceding content-free usage frame")?;
        let mut held = Vec::new();
        emit(&mut held, &usage);
        emit(&mut held, "[DONE]");
        Ok(Ended {
            response_sha256: self.digest.finalize().into(),
            held,
        })
    }

    fn event(&mut self, line: &str, output: &mut Vec<u8>) -> Result<()> {
        let Some(data) = line.strip_prefix("data:").map(str::trim_start) else {
            return Ok(());
        };
        ensure!(!self.done, "upstream event after [DONE]");
        if data == "[DONE]" {
            self.done = true;
            return Ok(());
        }
        let Ok(Value::Object(mut chunk)) = parse_unique_json(data.as_bytes()) else {
            bail!("upstream event is not a unique-key JSON object");
        };
        let usage = chunk.get("usage").filter(|usage| !usage.is_null());
        let content_free = chunk
            .get("choices")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty);
        match (usage, content_free) {
            (Some(usage), true) => {
                require_billable(usage)?;
                self.held_usage = Some(data.to_owned());
            }
            (Some(_), false) => {
                self.held_usage = None;
                chunk.remove("usage");
                emit(output, &Value::Object(chunk).to_string());
            }
            (None, _) => {
                self.held_usage = None;
                emit(output, data);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test fixtures fail the test")]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn content(text: &str) -> String {
        serde_json::json!({"choices": [{"index": 0, "delta": {"content": text}}]}).to_string()
    }

    pub(crate) fn usage() -> String {
        serde_json::json!({
            "choices": [],
            "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
        })
        .to_string()
    }

    pub(crate) fn sse(events: &[&str]) -> String {
        let mut output = Vec::new();
        for data in events {
            emit(&mut output, data);
        }
        String::from_utf8(output).unwrap()
    }

    fn run(chunks: &[&[u8]]) -> Result<(Vec<u8>, Ended)> {
        let mut tail = Tail::default();
        let mut passed = Vec::new();
        for chunk in chunks {
            passed.extend(tail.feed(chunk)?);
        }
        Ok((passed, tail.finish()?))
    }

    #[test]
    fn content_passes_and_usage_with_done_is_held() {
        let body = sse(&[&content("hi"), &content(" there"), &usage(), "[DONE]"]);
        let (passed, ended) = run(&[body.as_bytes()]).unwrap();
        assert_eq!(
            String::from_utf8(passed).unwrap(),
            sse(&[&content("hi"), &content(" there")])
        );
        assert_eq!(
            String::from_utf8(ended.held).unwrap(),
            sse(&[&usage(), "[DONE]"])
        );
        assert_eq!(
            ended.response_sha256,
            <[u8; 32]>::from(Sha256::digest(body.as_bytes()))
        );
    }

    #[test]
    fn the_digest_covers_every_byte_however_the_body_is_split() {
        let body = format!(
            ": keep-alive\n\n{}",
            sse(&[&content("é"), &usage(), "[DONE]"])
        );
        let bytes = body.as_bytes();
        let whole = run(&[bytes]).unwrap();
        for split in 1..bytes.len() {
            let (passed, ended) = run(&[&bytes[..split], &bytes[split..]]).unwrap();
            assert_eq!(passed, whole.0);
            assert_eq!(ended.response_sha256, whole.1.response_sha256);
        }
    }

    #[test]
    fn running_usage_on_a_content_chunk_never_passes() {
        let running = serde_json::json!({
            "choices": [{"index": 0, "delta": {"content": "hi"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 1, "total_tokens": 11},
        })
        .to_string();
        let body = sse(&[&running, &usage(), "[DONE]"]);
        let (passed, _) = run(&[body.as_bytes()]).unwrap();
        let passed = String::from_utf8(passed).unwrap();
        assert!(!passed.contains("usage"), "{passed}");
        assert!(passed.contains("hi"), "{passed}");
    }

    #[test]
    fn a_stream_that_ends_without_usage_or_done_releases_nothing() {
        for body in [
            sse(&[&content("hi"), &usage()]),
            sse(&[&content("hi"), "[DONE]"]),
            sse(&[&usage(), &content("late"), "[DONE]"]),
            format!("{}data: {{\"choices\"", sse(&[&usage(), "[DONE]"])),
        ] {
            assert!(run(&[body.as_bytes()]).is_err(), "{body}");
        }
    }

    #[test]
    fn malformed_or_late_events_abort_the_stream() {
        let unbillable = serde_json::json!({"choices": [], "usage": {"prompt_tokens": 1}});
        for body in [
            sse(&["not json"]),
            sse(&[&unbillable.to_string()]),
            sse(&[&usage(), "[DONE]", &content("after")]),
            sse(&[&usage(), "[DONE]", "[DONE]"]),
            sse(&[
                r#"{"choices":[{"delta":{"content":"hi"}}],"usage":null,"usage":{"total_tokens":3}}"#,
            ]),
        ] {
            let mut tail = Tail::default();
            assert!(tail.feed(body.as_bytes()).is_err(), "{body}");
        }
        let mut tail = Tail::default();
        assert!(tail.feed(&[0xff, b'\n']).is_err());
        let mut tail = Tail::default();
        assert!(tail.feed(&vec![b'a'; MAX_LINE_BYTES + 1]).is_err());
        let mut complete = vec![b'a'; MAX_LINE_BYTES + 1];
        complete.push(b'\n');
        let mut tail = Tail::default();
        assert!(tail.feed(&complete).is_err());
    }
}
