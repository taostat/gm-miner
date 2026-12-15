#![expect(
    clippy::unwrap_used,
    reason = "test fixtures intentionally fail hard on malformed local values"
)]

use super::*;
use crate::near_verify::e2ee::tests::{ModelSide, OpenedRequest, MODEL, NOW, PATH};
use crate::near_verify::e2ee::{seal, Envelope};

pub(crate) fn content(text: &str, total: u64) -> Value {
    serde_json::json!({
        "id": "chatcmpl-1",
        "model": MODEL,
        "choices": [{"index": 0, "delta": {"content": text}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": total - 10, "total_tokens": total},
    })
}

pub(crate) fn usage_chunk(total: u64) -> Value {
    serde_json::json!({
        "id": "chatcmpl-1",
        "model": MODEL,
        "choices": [],
        "usage": {"prompt_tokens": 10, "completion_tokens": total - 10, "total_tokens": total},
    })
}

pub(crate) fn completion() -> Value {
    serde_json::json!({
        "id": "chatcmpl-2",
        "object": "chat.completion",
        "model": MODEL,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
    })
}

/// The model side of one streamed request, framing events as the gateway relays them.
pub(crate) struct Upstream {
    pub(crate) opened: OpenedRequest,
    seq: u64,
}

impl Upstream {
    pub(crate) fn new(opened: OpenedRequest) -> Self {
        Self { opened, seq: 0 }
    }

    pub(crate) fn event(&mut self, payload: &Value) -> String {
        let frame = self
            .opened
            .seal(payload, FrameKind::StreamEvent, self.seq, false);
        self.seq += 1;
        relay("encrypted_event", &frame)
    }

    pub(crate) fn end(&mut self) -> String {
        let payload = serde_json::json!({"chunk_count": self.seq});
        let frame = self
            .opened
            .seal(&payload, FrameKind::StreamEnd, self.seq, true);
        self.seq += 1;
        relay("encrypted_end", &frame)
    }

    pub(crate) fn abort(&mut self) -> String {
        self.abort_with(&Value::from(500))
    }

    // inference-proxy `build_stream_abort_frame` (e5fc15a): a sanitized
    // descriptor whose `code` is the failure's HTTP status, if it had one.
    pub(crate) fn abort_with(&mut self, code: &Value) -> String {
        let payload = serde_json::json!({
            "chunk_count": self.seq,
            "error": {"message": "Upstream request failed", "type": "BadRequestError", "code": code},
        });
        let frame = self
            .opened
            .seal(&payload, FrameKind::StreamAbort, self.seq, true);
        self.seq += 1;
        relay("encrypted_abort", &frame)
    }

    pub(crate) fn happy(&mut self) -> Vec<String> {
        vec![
            ": keep-alive\n\n".to_owned(),
            self.event(&content("Hel", 11)),
            self.event(&content("lo", 12)),
            self.event(&usage_chunk(12)),
            self.end(),
            "data: [DONE]\n\n".to_owned(),
        ]
    }
}

fn relay(field: &str, frame: &str) -> String {
    let outer = serde_json::json!({
        "id": "outer-id",
        "model": "z-ai/glm-5.2",
        "usage": {"total_tokens": 424_242},
        field: frame,
    });
    format!("data: {outer}\n\n")
}

pub(crate) fn sealed_request(stream: bool) -> (ResponseOpener, OpenedRequest) {
    let model = ModelSide::new(7);
    let body = serde_json::to_vec(&serde_json::json!({"model": MODEL, "stream": stream})).unwrap();
    let envelope = Envelope {
        path: PATH,
        model: MODEL,
        stream: Some(stream),
    };
    let sealed = seal(&body, &model.key(), envelope, NOW).unwrap();
    let opened = model
        .open(&sealed.body, PATH, &sealed.reply_key_hex, NOW)
        .unwrap();
    (sealed.opener, opened)
}

fn run(events: &[String], opener: ResponseOpener) -> Result<String> {
    let mut decryptor = StreamDecryptor::new(opener, MODEL);
    let mut output = Vec::new();
    for event in events {
        output.extend(decryptor.feed(event.as_bytes())?);
    }
    decryptor.finish()?;
    Ok(String::from_utf8(output).unwrap())
}

fn streamed() -> (ResponseOpener, Upstream) {
    let (opener, opened) = sealed_request(true);
    (opener, Upstream::new(opened))
}

#[test]
fn a_well_formed_stream_releases_only_decrypted_content_then_usage_and_done() {
    let (opener, mut upstream) = streamed();
    let output = run(&upstream.happy(), opener).unwrap();
    let events: Vec<&str> = output
        .split("\n\n")
        .filter_map(|event| event.strip_prefix("data: "))
        .collect();
    assert_eq!(events.len(), 4, "{output}");
    let first: Value = serde_json::from_str(events[0]).unwrap();
    assert_eq!(first["choices"][0]["delta"]["content"], "Hel");
    assert!(first.get("usage").is_none(), "running usage was forwarded");
    assert_eq!(
        serde_json::from_str::<Value>(events[2]).unwrap(),
        usage_chunk(12)
    );
    assert_eq!(events[3], "[DONE]");
    assert!(!output.contains("424242") && !output.contains("outer-id"));
    assert!(!output.contains("glm-5.2"));
}

#[test]
fn a_stream_cut_before_the_end_frame_fails_without_releasing_usage() {
    let (opener, mut upstream) = streamed();
    let events = vec![
        upstream.event(&content("Hel", 11)),
        upstream.event(&usage_chunk(11)),
    ];
    let mut decryptor = StreamDecryptor::new(opener, MODEL);
    let mut output = Vec::new();
    for event in &events {
        output.extend(decryptor.feed(event.as_bytes()).unwrap());
    }
    assert!(decryptor.finish().is_err());
    let text = String::from_utf8(output).unwrap();
    assert!(
        !text.contains("usage") && !text.contains("[DONE]"),
        "{text}"
    );
}

#[test]
fn a_plaintext_done_cannot_stand_in_for_the_end_frame() {
    let (opener, mut upstream) = streamed();
    let events = vec![
        upstream.event(&content("Hel", 11)),
        upstream.event(&usage_chunk(11)),
        "data: [DONE]\n\n".to_owned(),
    ];
    assert!(run(&events, opener).is_err());
}

#[test]
fn a_dropped_or_reordered_frame_fails() {
    let (opener, mut upstream) = streamed();
    let first = upstream.event(&content("a", 11));
    let second = upstream.event(&content("b", 12));
    assert!(run(&[second.clone(), first], opener).is_err());
    let (opener, mut upstream) = streamed();
    let _dropped = upstream.event(&content("a", 11));
    let kept = upstream.event(&content("b", 12));
    assert!(run(&[kept], opener).is_err());
}

#[test]
fn an_end_frame_committing_to_another_count_fails() {
    let (opener, mut upstream) = streamed();
    let usage = upstream.event(&usage_chunk(11));
    let payload = serde_json::json!({"chunk_count": 5});
    let frame = upstream
        .opened
        .seal(&payload, FrameKind::StreamEnd, 1, true);
    assert!(run(&[usage, relay("encrypted_end", &frame)], opener).is_err());
}

#[test]
fn plaintext_or_unknown_events_fail() {
    for event in [
        "data: {\"choices\":[{\"delta\":{\"content\":\"injected\"}}]}\n\n",
        "data: {\"error\":{\"message\":\"gateway\"}}\n\n",
        "data: not json\n\n",
    ] {
        let (opener, mut upstream) = streamed();
        let mut events = vec![event.to_owned()];
        events.extend(upstream.happy());
        assert!(run(&events, opener).is_err(), "{event}");
    }
}

#[test]
fn an_event_with_two_frames_fails() {
    let (opener, mut upstream) = streamed();
    let event = upstream.event(&content("a", 11));
    let doubled = event.replacen(
        "\"encrypted_event\"",
        "\"encrypted_end\":\"00\",\"encrypted_event\"",
        1,
    );
    assert!(run(&[doubled], opener).is_err());
}

#[test]
fn an_authenticated_abort_fails_the_stream() {
    let (opener, mut upstream) = streamed();
    let events = vec![upstream.event(&content("a", 11)), upstream.abort()];
    let error = run(&events, opener).unwrap_err();
    let abort = error.downcast_ref::<ModelAbort>().unwrap();
    assert_eq!(
        (abort.kind.as_str(), abort.code),
        ("BadRequestError", Some(500))
    );
}

#[test]
fn a_tampered_frame_fails() {
    let (opener, mut upstream) = streamed();
    let event = upstream.event(&content("a", 11));
    let tampered = event.replacen("encrypted_event\":\"", "encrypted_event\":\"00", 1);
    assert!(run(&[tampered], opener).is_err());
}

#[test]
fn frames_from_another_response_salt_fail() {
    let (opener, mut upstream) = streamed();
    let first = upstream.event(&content("a", 11));
    upstream.opened.salt = [9; 16];
    let second = upstream.event(&content("b", 12));
    assert!(run(&[first, second], opener).is_err());
}

#[test]
fn a_chunk_naming_another_model_fails() {
    let (opener, mut upstream) = streamed();
    let mut swapped = content("a", 11);
    swapped["model"] = Value::from("z-ai/glm-5.2");
    assert!(run(&[upstream.event(&swapped)], opener).is_err());
}

#[test]
fn an_event_after_the_end_fails() {
    let (opener, mut upstream) = streamed();
    let mut events = upstream.happy();
    events.push(upstream.event(&content("late", 13)));
    assert!(run(&events, opener).is_err());
}

#[test]
fn falling_usage_fails() {
    let (opener, mut upstream) = streamed();
    let events = vec![
        upstream.event(&content("a", 12)),
        upstream.event(&content("b", 11)),
    ];
    assert!(run(&events, opener).is_err());
}

#[test]
fn the_stream_records_the_decrypted_completion_id() {
    let (opener, mut upstream) = streamed();
    let mut decryptor = StreamDecryptor::new(opener, MODEL);
    for event in upstream.happy() {
        decryptor.feed(event.as_bytes()).unwrap();
    }
    decryptor.finish().unwrap();
    assert_eq!(decryptor.id(), Some("chatcmpl-1"));
}

fn sealed_completion(opened: &OpenedRequest, payload: &Value) -> Vec<u8> {
    let frame = opened.seal(payload, FrameKind::Response, 0, true);
    serde_json::to_vec(&serde_json::json!({
        "id": "outer",
        "model": MODEL,
        "usage": {"total_tokens": 1},
        "encrypted_response": frame,
    }))
    .unwrap()
}

#[test]
fn a_complete_response_releases_the_decrypted_body_only() {
    let (opener, opened) = sealed_request(false);
    let body = sealed_completion(&opened, &completion());
    let (json, id) = open_complete(opener, &body, MODEL, true).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&json).unwrap(),
        completion()
    );
    assert_eq!(id.as_deref(), Some("chatcmpl-2"));
}

#[test]
fn a_plaintext_complete_response_is_a_downgrade_and_fails() {
    let (opener, _opened) = sealed_request(false);
    let body = serde_json::to_vec(&completion()).unwrap();
    let error = open_complete(opener, &body, MODEL, true).unwrap_err();
    assert!(
        format!("{error:#}").contains("encrypted_response"),
        "{error:#}"
    );
}

#[test]
fn a_complete_response_for_another_model_or_without_usage_fails() {
    let (opener, opened) = sealed_request(false);
    let mut swapped = completion();
    swapped["model"] = Value::from("z-ai/glm-5.2");
    assert!(open_complete(opener, &sealed_completion(&opened, &swapped), MODEL, true).is_err());
    let (opener, opened) = sealed_request(false);
    let mut unbilled = completion();
    unbilled.as_object_mut().unwrap().remove("usage");
    let body = sealed_completion(&opened, &unbilled);
    assert!(open_complete(opener, &body, MODEL, true).is_err());
}

#[test]
fn complete_chat_cached_tokens_are_part_of_the_prompt() {
    for (cached, valid) in [
        (Value::Null, true),
        (3.into(), true),
        (4.into(), false),
        ((-1).into(), false),
    ] {
        let (opener, opened) = sealed_request(false);
        let mut answer = completion();
        answer["usage"]["prompt_tokens_details"] = serde_json::json!({"cached_tokens":cached});
        let body = sealed_completion(&opened, &answer);
        assert_eq!(
            open_complete(opener, &body, MODEL, true).is_ok(),
            valid,
            "{cached}"
        );
    }
}

#[test]
fn streamed_chat_cached_tokens_are_part_of_the_prompt() {
    for cached in [10, 11] {
        let (opener, mut upstream) = streamed();
        let mut final_usage = usage_chunk(11);
        final_usage["usage"]["prompt_tokens_details"] = serde_json::json!({"cached_tokens":cached});
        let events = [
            upstream.event(&content("x", 11)),
            upstream.event(&final_usage),
            upstream.end(),
        ];
        assert_eq!(run(&events, opener).is_ok(), cached == 10);
    }
}

#[test]
fn an_image_response_needs_no_usage() {
    let (opener, opened) = sealed_request(false);
    let image = serde_json::json!({"created": 1, "data": [{"b64_json": "aGk="}]});
    let (json, id) =
        open_complete(opener, &sealed_completion(&opened, &image), MODEL, false).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&json).unwrap(), image);
    assert_eq!(id, None);
}

#[test]
fn a_streamed_frame_is_not_a_complete_response() {
    let (opener, opened) = sealed_request(false);
    let frame = opened.seal(&completion(), FrameKind::StreamEvent, 0, false);
    let body = serde_json::to_vec(&serde_json::json!({"encrypted_response": frame})).unwrap();
    assert!(open_complete(opener, &body, MODEL, true).is_err());
}

#[test]
fn a_content_chunk_without_usage_passes_through_byte_for_byte() {
    let (opener, mut upstream) = streamed();
    let mut chunk = content("Hel", 11);
    chunk.as_object_mut().unwrap().remove("usage");
    let event = upstream.event(&chunk);
    let mut decryptor = StreamDecryptor::new(opener, MODEL);
    let output = decryptor.feed(event.as_bytes()).unwrap();
    assert_eq!(output, format!("data: {chunk}\n\n").into_bytes());
}

#[test]
fn events_split_across_reads_are_reassembled() {
    let (opener, mut upstream) = streamed();
    let whole: String = upstream.happy().concat();
    let mut decryptor = StreamDecryptor::new(opener, MODEL);
    let mut output = Vec::new();
    for piece in whole.as_bytes().chunks(7) {
        output.extend(decryptor.feed(piece).unwrap());
    }
    decryptor.finish().unwrap();
    assert_eq!(decryptor.id(), Some("chatcmpl-1"));
    assert!(String::from_utf8(output)
        .unwrap()
        .ends_with("data: [DONE]\n\n"));
}

#[test]
fn a_payload_with_line_breaks_is_re_encoded_as_one_event() {
    let payload = b"{\n\"model\": \"z-ai/glm-5.3-flash\",\n\"choices\": [{}]\n}";
    let mut written = Vec::new();
    emit(&mut written, payload).unwrap();
    assert_eq!(
        written,
        b"data: {\"model\":\"z-ai/glm-5.3-flash\",\"choices\":[{}]}\n\n"
    );
}

#[test]
fn a_null_model_or_non_object_chunk_fails() {
    let (opener, mut upstream) = streamed();
    let mut nulled = content("a", 11);
    nulled["model"] = Value::Null;
    assert!(run(&[upstream.event(&nulled)], opener).is_err());
    let (opener, mut upstream) = streamed();
    assert!(run(&[upstream.event(&serde_json::json!([MODEL]))], opener).is_err());
}

#[test]
fn an_oversized_event_fails_however_it_is_chunked() {
    let line = format!("data: {}\n\n", "x".repeat(MAX_EVENT_BYTES));
    let (opener, _) = streamed();
    let error = StreamDecryptor::new(opener, MODEL)
        .feed(line.as_bytes())
        .unwrap_err();
    assert!(format!("{error:#}").contains("exceeds"), "{error:#}");
    let (opener, _) = streamed();
    let mut decryptor = StreamDecryptor::new(opener, MODEL);
    let (head, tail) = line.as_bytes().split_at(MAX_EVENT_BYTES);
    decryptor.feed(head).unwrap();
    let error = decryptor.feed(tail).unwrap_err();
    assert!(format!("{error:#}").contains("exceeds"), "{error:#}");
}

#[test]
fn the_completion_id_is_ready_at_the_authenticated_end_before_done() {
    let (opener, mut upstream) = streamed();
    let mut decryptor = StreamDecryptor::new(opener, MODEL);
    let mut events = upstream.happy();
    let done = events.pop().unwrap();
    let end = events.pop().unwrap();
    for event in &events {
        decryptor.feed(event.as_bytes()).unwrap();
    }
    assert!(!decryptor.ended());
    decryptor.feed(end.as_bytes()).unwrap();
    assert!(decryptor.ended());
    assert_eq!(decryptor.id(), Some("chatcmpl-1"));
    assert_eq!(decryptor.feed(done.as_bytes()).unwrap(), b"");
}

fn agent_chunk(delta: &Value, finish: Option<&str>) -> Value {
    serde_json::json!({
        "id": "chatcmpl-1",
        "model": MODEL,
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
    })
}

#[test]
fn usage_survives_a_tool_result_and_an_iteration_limit_finish() {
    let (opener, mut upstream) = streamed();
    let tool = serde_json::json!({"nearai_tool_result": {"status": "ok", "output": "x"}});
    let events = vec![
        upstream.event(&content("Hel", 11)),
        upstream.event(&usage_chunk(11)),
        upstream.event(&agent_chunk(&tool, None)),
        upstream.event(&agent_chunk(&serde_json::json!({}), Some("stop"))),
        upstream.end(),
    ];
    let output = run(&events, opener).unwrap();
    assert!(output.ends_with("data: [DONE]\n\n"), "{output}");
    assert!(output.contains("\"total_tokens\":11"), "{output}");
}

#[test]
fn a_content_free_stop_preserves_final_usage() {
    for empty in [Value::Null, Value::from("")] {
        let (opener, mut upstream) = streamed();
        let stop = agent_chunk(&serde_json::json!({"content": empty}), Some("stop"));
        let events = [
            upstream.event(&content("hi", 11)),
            upstream.event(&usage_chunk(11)),
            upstream.event(&stop),
            upstream.end(),
        ];
        let output = run(&events, opener).unwrap();
        assert_eq!(output.matches("\"usage\"").count(), 1);
        assert!(output.ends_with(&format!("data: {}\n\ndata: [DONE]\n\n", usage_chunk(11))));
    }
}

#[test]
fn generated_content_after_the_usage_chunk_withholds_it() {
    for (delta, finish) in [
        (serde_json::json!({"content": "more"}), None),
        (serde_json::json!({"content": "more"}), Some("stop")),
        (
            serde_json::json!({"content": null, "reasoning_content": "more"}),
            Some("stop"),
        ),
    ] {
        let (opener, mut upstream) = streamed();
        let events = [
            upstream.event(&usage_chunk(11)),
            upstream.event(&agent_chunk(&delta, finish)),
            upstream.end(),
        ];
        assert!(run(&events, opener)
            .unwrap_err()
            .to_string()
            .contains("without final usage"));
    }
}

// The shape of inference-proxy's own v4 stream test (tests/e2ee_v4.rs @ e5fc15a).
#[test]
fn final_usage_on_the_last_content_delta_is_released_at_the_end() {
    let (opener, mut upstream) = streamed();
    let mut last = content("lo", 16);
    last["choices"][0]["finish_reason"] = "stop".into();
    let events = vec![
        upstream.event(&agent_chunk(&serde_json::json!({"content": "Hel"}), None)),
        upstream.event(&last),
        upstream.end(),
    ];
    let output = run(&events, opener).unwrap();
    let events: Vec<Value> = output
        .split("\n\n")
        .filter_map(|event| event.strip_prefix("data: "))
        .filter(|event| *event != "[DONE]")
        .map(|event| serde_json::from_str(event).unwrap())
        .collect();
    assert_eq!(events.len(), 3, "{output}");
    assert!(events[1].get("usage").is_none(), "{output}");
    assert_eq!(events[1]["choices"][0]["finish_reason"], "stop");
    assert_eq!(events[2], usage_chunk(16));
    assert!(output.ends_with("data: [DONE]\n\n"), "{output}");
}

fn choice_content(index: u64, completion: u64) -> Value {
    let mut chunk = content("x", 10 + completion);
    chunk["choices"][0]["index"] = index.into();
    chunk
}

#[test]
fn interleaved_choices_report_usage_per_choice() {
    let (opener, mut upstream) = streamed();
    let events = vec![
        upstream.event(&choice_content(0, 8)),
        upstream.event(&choice_content(1, 3)),
        upstream.event(&choice_content(0, 9)),
        upstream.event(&choice_content(1, 4)),
        upstream.event(&usage_chunk(23)),
        upstream.end(),
    ];
    let output = run(&events, opener).unwrap();
    assert!(output.contains("\"total_tokens\":23"), "{output}");
    let (opener, mut upstream) = streamed();
    let events = vec![
        upstream.event(&choice_content(1, 4)),
        upstream.event(&choice_content(1, 3)),
    ];
    assert!(run(&events, opener).is_err());
}

#[test]
fn several_choices_need_the_aggregate_usage_chunk() {
    let (opener, mut upstream) = streamed();
    let events = vec![
        upstream.event(&choice_content(1, 4)),
        upstream.event(&choice_content(0, 9)),
        upstream.end(),
    ];
    let error = run(&events, opener).unwrap_err();
    assert!(
        format!("{error:#}").contains("without final usage"),
        "{error:#}"
    );
}

#[test]
fn running_usage_needs_a_terminal_chunk() {
    let (opener, mut upstream) = streamed();
    let events = [upstream.event(&content("partial", 12)), upstream.end()];
    assert!(run(&events, opener)
        .unwrap_err()
        .to_string()
        .contains("without final usage"));
}

#[test]
fn final_usage_covers_every_reported_choice() {
    for counts in [vec![9], vec![5, 4]] {
        let (opener, mut upstream) = streamed();
        let mut events = counts
            .into_iter()
            .enumerate()
            .map(|(index, count)| upstream.event(&choice_content(index.try_into().unwrap(), count)))
            .collect::<Vec<_>>();
        events.push(upstream.event(&usage_chunk(18)));
        events.push(upstream.end());
        assert!(run(&events, opener).is_err());
    }
}

#[test]
fn a_second_choice_finish_needs_aggregate_usage() {
    let (opener, mut upstream) = streamed();
    let mut last = content("last", 11);
    last["choices"][0]["finish_reason"] = "stop".into();
    let mut second = agent_chunk(&serde_json::json!({}), Some("stop"));
    second["choices"][0]["index"] = 1.into();
    let events = [
        upstream.event(&last),
        upstream.event(&second),
        upstream.end(),
    ];
    assert!(run(&events, opener).is_err());
}

#[test]
fn usage_counts_must_have_a_representable_sum() {
    let usage = serde_json::json!({"prompt_tokens":u64::MAX, "completion_tokens":1});
    assert!(require_billable(&usage).is_err());
}

#[test]
fn null_error_fields_preserve_stream_content_and_final_usage() {
    let (opener, mut upstream) = streamed();
    let mut first = content("hi", 11);
    first.as_object_mut().unwrap().remove("usage");
    let mut last = content("!", 12);
    last["choices"][0]["finish_reason"] = "stop".into();
    let mut usage = usage_chunk(12);
    for chunk in [&mut first, &mut last, &mut usage] {
        chunk["error"] = Value::Null;
    }
    let events = [
        upstream.event(&first),
        upstream.event(&last),
        upstream.event(&usage),
        upstream.end(),
    ];
    let output = run(&events, opener).unwrap();
    assert!(!output.contains("\"error\""), "{output}");
    assert!(output.contains("\"content\":\"hi\""), "{output}");
    assert!(output.contains("\"content\":\"!\""), "{output}");
    assert_eq!(output.matches("\"usage\"").count(), 1);
    assert!(output.ends_with(&format!("data: {}\n\ndata: [DONE]\n\n", usage_chunk(12))));
}

#[test]
fn a_decrypted_error_is_never_a_billable_finish() {
    let mut failed = content("partial", 11);
    failed["choices"][0]["finish_reason"] = "error".into();
    let mut aborted = content("partial", 11);
    aborted["choices"][0]["finish_reason"] = "abort".into();
    let mut with_error = usage_chunk(11);
    with_error["error"] = serde_json::json!({"message": "generation failed"});
    for payload in [failed, aborted, with_error] {
        let (opener, mut upstream) = streamed();
        assert!(run(&[upstream.event(&payload), upstream.end()], opener).is_err());
        let (opener, opened) = sealed_request(false);
        let body = sealed_completion(&opened, &payload);
        assert!(open_complete(opener, &body, MODEL, true).is_err());
    }
}
