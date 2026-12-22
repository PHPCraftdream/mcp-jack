//! Pipe tests: handler bytes in, signed frames out, every body checked with
//! [`StreamVerifier`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::user_key::ServerSigningKey;

use crate::client::rotation_auth::RotationResponseKey;
use crate::server::stream::{
    events_stream_result, PipeStop, StreamLimits, StreamOptions, StreamPipe, StreamPipeBuilder,
};
use crate::stream::{
    parse_frame, signal_data, FrameKind, SignedOpen, SseReader, StaticStreamSigner, StreamBuilder,
    StreamCode, StreamSigner, StreamVerifier, StreamVerifierBuilder, MIN_FRAME_MAX_BYTES,
};

// TEST ONLY: spec/fixtures/keys.json ("svc").
const SEED_HEX: &str = "cc9e39e830a43e09c6372b14852ef80a2bb8e7b1aa4c04bf076f33e0aad2c901";
const KID: &str = "wltl591LbtvQV2vee3U5IpVRhqVxpnEeuh1NZh_mL88";
const REQUEST_SIG: &str =
    "OsOug0yCJZPIkJ5Huk2UcIxlstzaz4b22EBRHfQHO0YgoHkDflI7kNPpSGO4HzueDASfxlEQRL1Kt45PN0pfBw";
const SID: &str = "q9nUNYuH-Xf_cgJBVu4_Dg";
const OPEN_TS: i64 = 1767225600;
const NOTIFY: &str = r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"t1","progress":1}}"#;
const NOTIFY_2: &str = r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"t1","progress":2}}"#;
const FINAL: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;

fn hex_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (index, pair) in SEED_HEX.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(pair).expect("ASCII hex");
        seed[index] = u8::from_str_radix(text, 16).expect("hex byte");
    }
    seed
}

fn signer() -> Arc<StaticStreamSigner> {
    Arc::new(StaticStreamSigner::new(
        ServerSigningKey::from_bytes(&hex_seed()),
        None,
    ))
}

/// Milliseconds since the Unix epoch for `offset_seconds` after the open.
fn ms(offset_seconds: i64) -> i64 {
    OPEN_TS * 1000 + offset_seconds * 1000
}

fn limits() -> StreamLimits {
    StreamOptions::default().limits(30)
}

fn open(signer: &StaticStreamSigner) -> SignedOpen {
    StreamBuilder::open(200, REQUEST_SIG, KID, OPEN_TS, SID, signer)
        .expect("open header signed")
        .1
}

fn pipe(
    signer: &Arc<StaticStreamSigner>,
    limits: StreamLimits,
    method: &str,
    request_id: Option<&str>,
    cutoff: Option<i64>,
) -> (StreamPipe, SignedOpen) {
    let open = open(signer.as_ref());
    let concrete = Arc::clone(signer);
    let signer: Arc<dyn StreamSigner> = concrete;
    let pipe = StreamPipeBuilder::new(
        SID.to_string(),
        open.sig.clone(),
        OPEN_TS,
        limits,
        method.to_string(),
        ms(0),
        signer,
    )
    .request_id(request_id.map(str::to_string))
    .cutoff(cutoff)
    .build();
    (pipe, open)
}

fn verifier(open: &SignedOpen, cutoff: Option<i64>) -> StreamVerifier {
    let keys = BTreeMap::from([(
        KID.to_string(),
        RotationResponseKey {
            public_key: signer().verifying_key(),
            not_before: 0,
            known_cutoff: cutoff,
        },
    )]);
    let mut verifier = StreamVerifierBuilder::new(keys, REQUEST_SIG)
        .clock(Arc::new(|| OPEN_TS))
        .build();
    verifier
        .open(200, &[("Jack-Auth".to_string(), open.jack_auth.clone())])
        .expect("valid open header");
    verifier
}

/// Verifies the whole body: messages, terminal code and verified frames.
fn verified(
    open: &SignedOpen,
    out: &[u8],
    cutoff: Option<i64>,
) -> (Vec<String>, Option<StreamCode>, usize) {
    let mut verifier = verifier(open, cutoff);
    let step = verifier.push(out, 0);
    let mut messages = step.messages;
    let mut terminal = step.terminal.map(|failure| failure.code);
    if terminal.is_none() {
        let step = verifier.finish(None);
        messages.extend(step.messages);
        terminal = step.terminal.map(|failure| failure.code);
    }
    (messages, terminal, verifier.frames_verified())
}

fn frames(out: &[u8]) -> Vec<crate::stream::JackFrame> {
    let mut reader = SseReader::new();
    reader
        .push(out, 0)
        .iter()
        .map(|event| parse_frame(&event.lines).expect("frame grammar"))
        .collect()
}

#[test]
fn default_builder_omits_request_id_and_cutoff() {
    let signer = signer();
    let open = open(signer.as_ref());
    let concrete = Arc::clone(&signer);
    let signer: Arc<dyn StreamSigner> = concrete;
    let mut pipe = StreamPipeBuilder::new(
        SID.to_string(),
        open.sig.clone(),
        OPEN_TS,
        limits(),
        "events/stream".to_string(),
        ms(0),
        signer,
    )
    .build();
    let mut out = Vec::new();
    assert!(pipe.push(format!("data: {FINAL}\n\n").as_bytes(), ms(0), &mut out));
    assert!(!pipe.last_message_is_final());
    assert!(pipe.tick(ms(2), &mut out), "no cutoff was configured");
    pipe.finish(ms(3), &mut out);

    let (messages, terminal, frames_verified) = verified(&open, &out, None);
    assert_eq!(messages, vec![FINAL.to_string()]);
    assert_eq!(terminal, None);
    assert_eq!(frames_verified, 2);
}

#[test]
fn one_message_then_end() {
    let signer = signer();
    let (mut pipe, open) = pipe(&signer, limits(), "tools/call", Some("1"), None);
    let mut out = Vec::new();
    let chunk = format!("data: {NOTIFY}\n\n");
    assert!(pipe.push(chunk.as_bytes(), ms(0), &mut out));
    assert!(!pipe.last_message_is_final());
    pipe.finish(ms(1), &mut out);
    assert_eq!(pipe.stopped(), None);
    assert_eq!(pipe.frames_written(), 2);
    let (messages, terminal, frames_verified) = verified(&open, &out, None);
    assert_eq!(messages, vec![NOTIFY.to_string()]);
    assert_eq!(terminal, None);
    assert_eq!(frames_verified, 2);
}

#[test]
fn multi_line_data_is_joined_with_lf() {
    let signer = signer();
    let (mut pipe, open) = pipe(&signer, limits(), "tools/call", Some("1"), None);
    let mut out = Vec::new();
    assert!(pipe.push(
        b"data: {\"a\":\ndata: 1}\n\ndata: [1,2]\n\n",
        ms(0),
        &mut out
    ));
    pipe.finish(ms(1), &mut out);
    let (messages, terminal, _) = verified(&open, &out, None);
    assert_eq!(
        messages,
        vec!["{\"a\":\n1}".to_string(), "[1,2]".to_string()]
    );
    assert_eq!(terminal, None);
}

#[test]
fn handler_id_and_retry_are_dropped() {
    let signer = signer();
    let (mut pipe, open) = pipe(&signer, limits(), "tools/call", Some("1"), None);
    let mut out = Vec::new();
    assert!(pipe.push(b"id: 7\nretry: 50\ndata: hello\n\n", ms(0), &mut out));
    pipe.finish(ms(1), &mut out);
    let wire = String::from_utf8(out.clone()).expect("UTF-8 wire");
    assert!(!wire.contains("id:"));
    assert!(!wire.contains("retry:"));
    let (messages, terminal, _) = verified(&open, &out, None);
    assert_eq!(messages, vec!["hello".to_string()]);
    assert_eq!(terminal, None);
}

#[test]
fn comments_are_ignored() {
    let signer = signer();
    let (mut pipe, open) = pipe(&signer, limits(), "tools/call", Some("1"), None);
    let mut out = Vec::new();
    assert!(pipe.push(b": keep-alive\n\ndata: hi\n\n", ms(0), &mut out));
    pipe.finish(ms(1), &mut out);
    let wire = String::from_utf8(out.clone()).expect("UTF-8 wire");
    assert!(!wire.contains("keep-alive"));
    let (messages, terminal, _) = verified(&open, &out, None);
    assert_eq!(messages, vec!["hi".to_string()]);
    assert_eq!(terminal, None);
}

#[test]
fn crlf_handler_output_is_normalised_to_lf() {
    let signer = signer();
    let (mut pipe, open) = pipe(&signer, limits(), "tools/call", Some("1"), None);
    let mut out = Vec::new();
    assert!(pipe.push(b"data: a\r\ndata: b\r\n\r\n", ms(0), &mut out));
    pipe.finish(ms(1), &mut out);
    assert!(!out.contains(&b'\r'));
    let (messages, terminal, _) = verified(&open, &out, None);
    assert_eq!(messages, vec!["a\nb".to_string()]);
    assert_eq!(terminal, None);
}

#[test]
fn quiet_cutoff_closes_at_known_cutoff_without_messages() {
    let signer = signer();
    let activation = OPEN_TS + 2;
    let (mut pipe, open) = pipe(&signer, limits(), "tools/call", Some("1"), Some(activation));
    let mut out = Vec::new();
    assert!(!pipe.tick(ms(2), &mut out));
    assert_eq!(pipe.stopped(), Some(PipeStop::Cutoff));
    let parsed = frames(&out);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].kind, FrameKind::End);
    assert!(parsed[0].ts < activation);
    assert!(parsed[0].ts >= OPEN_TS);
    let (messages, terminal, verified_frames) = verified(&open, &out, Some(activation));
    assert!(messages.is_empty());
    assert_eq!(terminal, None);
    assert_eq!(verified_frames, 1);
}

#[test]
fn successor_cutoff_announced_after_open_is_applied_to_quiet_stream() {
    let signer = signer();
    let (mut pipe, open) = pipe(&signer, limits(), "tools/call", Some("1"), None);
    let mut out = Vec::new();
    assert!(pipe.tick(ms(1), &mut out));
    assert!(pipe.push(format!("data: {NOTIFY}\n\n").as_bytes(), ms(1), &mut out));
    let activation = OPEN_TS + 3;
    pipe.update_cutoff(Some(activation));
    assert!(!pipe.tick(ms(3), &mut out));
    assert_eq!(pipe.stopped(), Some(PipeStop::Cutoff));
    let parsed = frames(&out);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].kind, FrameKind::Message);
    assert_eq!(parsed[1].kind, FrameKind::End);
    assert!(parsed[1].ts < activation);
    assert!(parsed[1].ts >= parsed[0].ts);
    let (messages, terminal, verified_frames) = verified(&open, &out, Some(activation));
    assert_eq!(messages, vec![NOTIFY.to_string()]);
    assert_eq!(terminal, None);
    assert_eq!(verified_frames, 2);
}

#[test]
fn one_push_can_contain_multiple_individually_valid_capped_messages() {
    let signer = signer();
    let limits = StreamLimits {
        frame_max_bytes: MIN_FRAME_MAX_BYTES,
        ..limits()
    };
    let (mut pipe, open) = pipe(&signer, limits, "tools/call", Some("1"), None);
    let message = "z".repeat(MIN_FRAME_MAX_BYTES);
    let chunk = format!("data: {message}\n\ndata: {message}\n\n");
    let mut out = Vec::new();
    assert!(pipe.push(chunk.as_bytes(), ms(0), &mut out));
    pipe.finish(ms(1), &mut out);
    let (messages, terminal, _) = verified(&open, &out, None);
    assert_eq!(messages, vec![message.clone(), message]);
    assert_eq!(terminal, None);
}

#[test]
fn oversize_handler_message_writes_the_signal_then_the_end() {
    let signer = signer();
    let limits = StreamLimits {
        frame_max_bytes: MIN_FRAME_MAX_BYTES,
        ..limits()
    };
    let (mut pipe, open) = pipe(&signer, limits, "tools/call", Some("1"), None);
    let mut out = Vec::new();
    let big = "x".repeat(MIN_FRAME_MAX_BYTES + 1);
    let chunk = format!("data: {big}\n\n");
    assert!(!pipe.push(chunk.as_bytes(), ms(0), &mut out));
    assert_eq!(
        pipe.stopped(),
        Some(PipeStop::Signal(StreamCode::FrameTooLarge))
    );
    assert_eq!(pipe.frames_written(), 2);
    let parsed = frames(&out);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].kind, FrameKind::Message);
    assert_eq!(
        parsed[0].data,
        signal_data(StreamCode::FrameTooLarge, MIN_FRAME_MAX_BYTES as u64).expect("signalled")
    );
    assert_eq!(parsed[1].kind, FrameKind::End);
    // The client ends at the signal; the end frame that follows is not read.
    let (messages, terminal, frames_verified) = verified(&open, &out, None);
    assert_eq!(messages, Vec::<String>::new());
    assert_eq!(terminal, Some(StreamCode::FrameTooLarge));
    assert_eq!(frames_verified, 1);
}

#[test]
fn oversize_unterminated_data_is_signalled_before_a_line_ends() {
    let signer = signer();
    let limits = StreamLimits {
        frame_max_bytes: MIN_FRAME_MAX_BYTES,
        ..limits()
    };
    let (mut pipe, _open) = pipe(&signer, limits, "tools/call", Some("1"), None);
    let mut out = Vec::new();
    let mut chunk = b"data: ".to_vec();
    chunk.extend(std::iter::repeat_n(b'x', MIN_FRAME_MAX_BYTES + 1));
    assert!(!pipe.push(&chunk, ms(0), &mut out));
    assert_eq!(
        pipe.stopped(),
        Some(PipeStop::Signal(StreamCode::FrameTooLarge))
    );
    assert_eq!(pipe.frames_written(), 2, "signal followed by end");
    assert!(pipe.reader_memory_bytes() <= MIN_FRAME_MAX_BYTES + 4096);
}

#[test]
fn framing_overhead_does_not_consume_data_value_cap() {
    let signer = signer();
    let limits = StreamLimits {
        frame_max_bytes: MIN_FRAME_MAX_BYTES,
        ..limits()
    };
    let (mut pipe, open) = pipe(&signer, limits, "tools/call", Some("1"), None);
    let mut chunk = b": ignored comment\nunknown: ignored metadata\ndata: ".to_vec();
    chunk.extend(std::iter::repeat_n(b'x', MIN_FRAME_MAX_BYTES));
    chunk.extend_from_slice(b"\n\n");
    let mut out = Vec::new();
    assert!(pipe.push(&chunk, ms(0), &mut out));
    pipe.finish(ms(1), &mut out);
    let (messages, terminal, _) = verified(&open, &out, None);
    assert_eq!(messages, vec!["x".repeat(MIN_FRAME_MAX_BYTES)]);
    assert_eq!(terminal, None);
}

#[test]
fn message_exactly_at_the_cap_is_accepted() {
    let signer = signer();
    let limits = StreamLimits {
        frame_max_bytes: MIN_FRAME_MAX_BYTES,
        ..limits()
    };
    let (mut pipe, open) = pipe(&signer, limits, "tools/call", Some("1"), None);
    let mut out = Vec::new();
    let big = "y".repeat(MIN_FRAME_MAX_BYTES);
    let chunk = format!("data: {big}\n\n");
    assert!(pipe.push(chunk.as_bytes(), ms(0), &mut out));
    pipe.finish(ms(1), &mut out);
    assert_eq!(pipe.stopped(), None);
    let (messages, terminal, frames_verified) = verified(&open, &out, None);
    assert_eq!(messages, vec![big]);
    assert_eq!(terminal, None);
    assert_eq!(frames_verified, 2);
}

#[test]
fn duration_close_writes_the_events_stream_result_then_the_end() {
    let signer = signer();
    let limits = StreamLimits {
        max_stream_duration_ms: 1_000,
        ..limits()
    };
    let (mut pipe, open) = pipe(&signer, limits, "events/stream", Some("1"), None);
    let mut out = Vec::new();
    let chunk = format!("data: {NOTIFY}\n\n");
    assert!(pipe.push(chunk.as_bytes(), ms(0), &mut out));
    assert!(!pipe.tick(ms(1), &mut out));
    assert_eq!(pipe.stopped(), Some(PipeStop::Duration));
    assert_eq!(pipe.frames_written(), 3);
    let (messages, terminal, frames_verified) = verified(&open, &out, None);
    assert_eq!(
        messages,
        vec![NOTIFY.to_string(), events_stream_result("1")]
    );
    assert_eq!(terminal, None);
    assert_eq!(frames_verified, 3);
}

#[test]
fn duration_close_writes_nothing_extra_after_the_final_response() {
    let signer = signer();
    let limits = StreamLimits {
        max_stream_duration_ms: 1_000,
        ..limits()
    };
    let (mut pipe, open) = pipe(&signer, limits, "events/stream", Some("1"), None);
    let mut out = Vec::new();
    assert!(pipe.push(format!("data: {FINAL}\n\n").as_bytes(), ms(0), &mut out));
    assert!(pipe.last_message_is_final());
    assert!(!pipe.tick(ms(1), &mut out));
    assert_eq!(pipe.stopped(), Some(PipeStop::Duration));
    assert_eq!(pipe.frames_written(), 2);
    let (messages, terminal, _) = verified(&open, &out, None);
    assert_eq!(messages, vec![FINAL.to_string()]);
    assert_eq!(terminal, None);
}

#[test]
fn duration_close_writes_nothing_for_another_method() {
    let signer = signer();
    let limits = StreamLimits {
        max_stream_duration_ms: 1_000,
        ..limits()
    };
    let (mut pipe, open) = pipe(&signer, limits, "tools/call", Some("1"), None);
    let mut out = Vec::new();
    assert!(pipe.push(format!("data: {NOTIFY}\n\n").as_bytes(), ms(0), &mut out));
    assert!(!pipe.tick(ms(1), &mut out));
    assert_eq!(pipe.stopped(), Some(PipeStop::Duration));
    assert_eq!(pipe.frames_written(), 2);
    let (messages, terminal, _) = verified(&open, &out, None);
    assert_eq!(messages, vec![NOTIFY.to_string()]);
    assert_eq!(terminal, None);
}

#[test]
fn cutoff_close_ends_below_the_activation() {
    let signer = signer();
    let activation = OPEN_TS + 2;
    let (mut pipe, open) = pipe(&signer, limits(), "tools/call", Some("1"), Some(activation));
    let mut out = Vec::new();
    assert!(pipe.push(format!("data: {NOTIFY}\n\n").as_bytes(), ms(0), &mut out));
    assert!(!pipe.push(format!("data: {NOTIFY_2}\n\n").as_bytes(), ms(2), &mut out));
    assert_eq!(pipe.stopped(), Some(PipeStop::Cutoff));
    assert_eq!(pipe.frames_written(), 2);
    let parsed = frames(&out);
    assert_eq!(parsed.len(), 2);
    for frame in &parsed {
        assert!(
            frame.ts < activation,
            "frame ts {} at or after {activation}",
            frame.ts
        );
    }
    assert_eq!(parsed[1].kind, FrameKind::End);
    // A later close must not write anything more.
    let len = out.len();
    pipe.finish(ms(5), &mut out);
    assert_eq!(out.len(), len);
    let (messages, terminal, frames_verified) = verified(&open, &out, Some(activation));
    assert_eq!(messages, vec![NOTIFY.to_string()]);
    assert_eq!(terminal, None);
    assert_eq!(frames_verified, 2);
}

#[test]
fn finish_is_idempotent() {
    let signer = signer();
    let (mut pipe, open) = pipe(&signer, limits(), "tools/call", Some("1"), None);
    let mut out = Vec::new();
    assert!(pipe.push(format!("data: {NOTIFY}\n\n").as_bytes(), ms(0), &mut out));
    pipe.finish(ms(1), &mut out);
    let len = out.len();
    pipe.finish(ms(2), &mut out);
    assert_eq!(out.len(), len);
    assert_eq!(pipe.frames_written(), 2);
    assert_eq!(pipe.stopped(), None);
    // A finished pipe writes nothing more on any path.
    assert!(!pipe.push(format!("data: {NOTIFY_2}\n\n").as_bytes(), ms(2), &mut out));
    assert!(!pipe.tick(ms(3), &mut out));
    assert_eq!(out.len(), len);
    let (messages, terminal, _) = verified(&open, &out, None);
    assert_eq!(messages, vec![NOTIFY.to_string()]);
    assert_eq!(terminal, None);
}

#[test]
fn tick_without_bytes_keeps_the_stream_open() {
    let signer = signer();
    let (mut pipe, open) = pipe(&signer, limits(), "tools/call", Some("1"), None);
    let mut out = Vec::new();
    assert!(pipe.tick(ms(1), &mut out));
    assert!(out.is_empty());
    assert_eq!(pipe.frames_written(), 0);
    assert_eq!(pipe.stopped(), None);
    pipe.finish(ms(2), &mut out);
    let (messages, terminal, frames_verified) = verified(&open, &out, None);
    assert_eq!(messages, Vec::<String>::new());
    assert_eq!(terminal, None);
    assert_eq!(frames_verified, 1);
}

#[test]
fn invalid_utf8_stops_after_an_end_frame() {
    let signer = signer();
    let (mut pipe, open) = pipe(&signer, limits(), "tools/call", Some("1"), None);
    let mut out = Vec::new();
    assert!(!pipe.push(b"data: \xff\n\n", ms(0), &mut out));
    assert_eq!(pipe.stopped(), Some(PipeStop::HandlerInvalid));
    assert_eq!(pipe.frames_written(), 1);
    let parsed = frames(&out);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].kind, FrameKind::End);
    let len = out.len();
    assert!(!pipe.push(b"data: ok\n\n", ms(1), &mut out));
    assert_eq!(out.len(), len);
    let (messages, terminal, frames_verified) = verified(&open, &out, None);
    assert_eq!(messages, Vec::<String>::new());
    assert_eq!(terminal, None);
    assert_eq!(frames_verified, 1);
}

#[test]
fn frames_written_counts_messages_signal_and_end() {
    let signer = signer();
    let (mut pipe, _open) = pipe(&signer, limits(), "tools/call", Some("1"), None);
    let mut out = Vec::new();
    let chunk = format!("data: {NOTIFY}\n\ndata: {NOTIFY_2}\n\n");
    assert!(pipe.push(chunk.as_bytes(), ms(0), &mut out));
    assert_eq!(pipe.frames_written(), 2);
    pipe.finish(ms(1), &mut out);
    assert_eq!(pipe.frames_written(), 3);
}

/// The end frame of a long quiet stream carries a current `ts`; the one of the last frame would
/// be outside the client's window.
#[test]
fn cutoff_close_of_a_quiet_stream_signs_a_fresh_end() {
    let signer = signer();
    let activation = OPEN_TS + 120;
    let (mut pipe, _) = pipe(&signer, limits(), "tools/call", Some("1"), Some(activation));
    let mut out = Vec::new();
    assert!(!pipe.tick(ms(119), &mut out));
    assert_eq!(pipe.stopped(), Some(PipeStop::Cutoff));
    let ends: Vec<i64> = frames(&out).iter().map(|frame| frame.ts).collect();
    assert_eq!(ends, [activation - 1]);

    // A tick that came late still signs below the activation.
    let (mut late, _) = self::pipe(&signer, limits(), "tools/call", Some("1"), Some(activation));
    let mut out = Vec::new();
    assert!(!late.tick(ms(500), &mut out));
    let ends: Vec<i64> = frames(&out).iter().map(|frame| frame.ts).collect();
    assert_eq!(ends, [activation - 1]);
}

/// A cutoff no `ts` is below ends the stream unsigned.
#[test]
fn cutoff_without_a_legal_ts_writes_no_end_frame() {
    let signer = signer();
    let (mut pipe, _) = pipe(&signer, limits(), "tools/call", Some("1"), None);
    let mut out = Vec::new();
    assert!(pipe.push(format!("data: {NOTIFY}\n\n").as_bytes(), ms(1), &mut out));
    let written = out.len();
    pipe.update_cutoff(Some(0));
    assert!(!pipe.tick(ms(1), &mut out));
    pipe.finish(ms(1), &mut out);
    assert_eq!(pipe.stopped(), Some(PipeStop::Cutoff));
    assert_eq!(out.len(), written, "nothing may be signed any more");
}

/// Spec 05 6.3: a timed close appends the events/stream result unless the last
/// message already answers the request. The Go and TypeScript tests use the
/// same table.
#[test]
fn duration_close_final_response_decision() {
    const RESULT: &str = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    let cases: [(&str, &[&str], bool); 7] = [
        ("final", &[RESULT], false),
        ("final then notification", &[RESULT, NOTIFY], true),
        (
            "null result",
            &[r#"{"jsonrpc":"2.0","id":1,"result":null}"#],
            false,
        ),
        (
            "null method",
            &[r#"{"jsonrpc":"2.0","id":1,"result":{},"method":null}"#],
            true,
        ),
        (
            "foreign id",
            &[r#"{"jsonrpc":"2.0","id":2,"result":{}}"#],
            true,
        ),
        (
            "result and error",
            &[r#"{"jsonrpc":"2.0","id":1,"result":{},"error":null}"#],
            true,
        ),
        ("neither", &[r#"{"jsonrpc":"2.0","id":1}"#], true),
    ];
    for (name, messages, appends) in cases {
        let signer = signer();
        let limits = StreamLimits {
            max_stream_duration_ms: 1_000,
            ..limits()
        };
        let (mut pipe, open) = pipe(&signer, limits, "events/stream", Some("1"), None);
        let mut out = Vec::new();
        for message in messages {
            assert!(pipe.push(format!("data: {message}\n\n").as_bytes(), ms(0), &mut out));
        }
        assert!(!pipe.tick(ms(1), &mut out), "{name}");
        let mut expected: Vec<String> = messages.iter().map(|m| (*m).to_string()).collect();
        if appends {
            expected.push(events_stream_result("1"));
        }
        let (delivered, terminal, _) = verified(&open, &out, None);
        assert_eq!(delivered, expected, "{name}");
        assert_eq!(terminal, None, "{name}");
    }
}
