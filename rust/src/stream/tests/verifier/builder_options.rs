//! Unit tests for the `StreamVerifierBuilder` defaults and options.

use super::*;

#[test]
fn builder_defaults_are_preserved() {
    // A default builder uses the system clock: a correctly signed opener at
    // the current Unix second is accepted without installing a custom clock.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time")
        .as_secs() as i64;
    let key = signer();
    let (mut stream, open) =
        StreamBuilder::open(200, REQUEST_SIG, KID, now, SID, &key).expect("open header signed");
    let mut verifier =
        StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG).build();
    verifier
        .open(200, &headers(&[open.jack_auth]))
        .expect("default system clock accepts current signed timestamp");
    // The frame must be signed by the stream this opener started.
    let frame = stream.frame(now, MSG_A, &key).expect("frame signed").1;
    let step = verifier.push(frame.as_bytes(), 0);
    assert_eq!(step.messages, vec![MSG_A]);
    assert_eq!(step.terminal, None);
}

#[test]
fn builder_options_drive_clock_and_defaults() {
    let calls = Arc::new(Mutex::new(0));
    let clock_calls = Arc::clone(&calls);
    let builder = StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG)
        .window_seconds(4)
        .frame_max_bytes(2048)
        .stream_idle_ms(1234)
        .consumer(StreamConsumer::Stdio)
        .clock(Arc::new(move || {
            *clock_calls.lock().expect("clock count") += 1;
            OPEN_TS
        }));
    let mut verifier = builder.build();
    let open = opened().1;
    verifier
        .open(200, &headers(std::slice::from_ref(&open.jack_auth)))
        .expect("custom clock accepts open");
    assert_eq!(*calls.lock().expect("clock count"), 1);

    let mut narrow_window =
        StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG)
            .window_seconds(4)
            .clock(clock(&[OPEN_TS + 5]))
            .build();
    assert_eq!(
        narrow_window
            .open(200, &headers(&[open.jack_auth]))
            .unwrap_err()
            .code,
        OutOfWindow
    );

    // The custom 2048-byte cap accepts its boundary and rejects one byte over.
    let at_limit = "a".repeat(2048);
    let frame = wires(&[(OPEN_TS, at_limit.as_str())]).concat();
    let step = verifier.push(frame.as_bytes(), 0);
    assert_eq!(step.messages, vec![at_limit]);
    assert_eq!(step.terminal, None);
    assert_eq!(*calls.lock().expect("clock count"), 2);

    let mut over = started(
        StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG)
            .frame_max_bytes(2048)
            .clock(Arc::new(|| OPEN_TS)),
    );
    let too_large = "a".repeat(2049);
    let frame = wires(&[(OPEN_TS, too_large.as_str())]).concat();
    assert_eq!(
        over.push(frame.as_bytes(), 0).terminal.unwrap().code,
        FrameTooLarge
    );

    let mut idle = started(
        StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG)
            .stream_idle_ms(1234)
            .clock(Arc::new(|| OPEN_TS)),
    );
    let frame = wires(&[(OPEN_TS, MSG_A)]).concat();
    assert_eq!(idle.push(frame.as_bytes(), 1234).messages, vec![MSG_A]);
    let mut idle_late = started(
        StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG)
            .stream_idle_ms(1234)
            .clock(Arc::new(|| OPEN_TS)),
    );
    assert_eq!(
        idle_late
            .push(frame.as_bytes(), 1235)
            .terminal
            .unwrap()
            .code,
        Idle
    );

    // Stdio mode is observable: unlike message mode, it refuses multiline values.
    let mut stdio = started(
        StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG)
            .consumer(StreamConsumer::Stdio)
            .clock(Arc::new(|| OPEN_TS)),
    );
    let frame = wires(&[(OPEN_TS, "line\nnext")]).concat();
    let step = stdio.push(frame.as_bytes(), 0);
    assert!(step.messages.is_empty());
    assert_eq!(step.terminal.unwrap().code, BadFrame);
}

#[test]
fn builder_window_is_behavioral() {
    let open = opened().1;
    let frame = wires(&[(OPEN_TS, MSG_A)]).concat();
    let open_headers = headers(&[open.jack_auth]);

    let mut narrow = config(&[OPEN_TS + 2, OPEN_TS + 2])
        .window_seconds(1)
        .build();
    let failure = narrow
        .open(200, &open_headers)
        .expect_err("open is outside the narrow window");
    assert_eq!(failure.code, OutOfWindow);

    let mut default = config(&[OPEN_TS + 2, OPEN_TS + 2]).build();
    default
        .open(200, &open_headers)
        .expect("open is in default window");
    let step = default.push(frame.as_bytes(), 0);
    assert_eq!(step.messages, vec![MSG_A]);
    assert_eq!(step.terminal, None);
}

#[test]
fn builder_idle_timeout_is_behavioral() {
    let open = opened().1;
    let frame = wires(&[(OPEN_TS, MSG_A)]).concat();
    let open_headers = headers(&[open.jack_auth]);

    let mut short_idle = config(&[OPEN_TS, OPEN_TS]).stream_idle_ms(1).build();
    short_idle.open(200, &open_headers).expect("valid open");
    let failure = short_idle
        .push(frame.as_bytes(), 2)
        .terminal
        .expect("2ms exceeds custom 1ms idle timeout");
    assert_eq!(failure.code, Idle);

    let mut default_idle = config(&[OPEN_TS, OPEN_TS]).build();
    default_idle.open(200, &open_headers).expect("valid open");
    let step = default_idle.push(frame.as_bytes(), 90_000);
    assert_eq!(step.messages, vec![MSG_A]);
    assert_eq!(step.terminal, None);

    let mut default_idle_late = config(&[OPEN_TS, OPEN_TS]).build();
    default_idle_late
        .open(200, &open_headers)
        .expect("valid open");
    let failure = default_idle_late
        .push(frame.as_bytes(), 90_001)
        .terminal
        .expect("one millisecond beyond default idle deadline");
    assert_eq!(failure.code, Idle);
}

#[test]
fn builder_nonpositive_settings_keep_defaults() {
    let open = opened().1;
    let open_headers = headers(&[open.jack_auth]);
    let body = body_of(&[(OPEN_TS, MSG_A)]);

    // Non-positive window and idle options resolve behaviorally to defaults:
    // +2 seconds is inside the 30-second window, while +31 is outside it.
    let mut inside = StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG)
        .window_seconds(-1)
        .frame_max_bytes(0)
        .stream_idle_ms(0)
        .clock(clock(&[OPEN_TS + 2, OPEN_TS + 2]))
        .build();
    inside
        .open(200, &open_headers)
        .expect("default 30-second window");
    assert_eq!(inside.push(&body, 0).messages, vec![MSG_A]);

    let future = StreamBuilder::open(200, REQUEST_SIG, KID, OPEN_TS + 31, SID, &signer())
        .expect("open header signed")
        .1;
    let mut outside = StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG)
        .window_seconds(-1)
        .clock(clock(&[OPEN_TS]))
        .build();
    assert_eq!(
        outside
            .open(200, &headers(&[future.jack_auth]))
            .unwrap_err()
            .code,
        OutOfWindow
    );

    // An unset cap selects the default 1 MiB cap; test the boundary with signed data.
    let at_limit = "a".repeat(DEFAULT_FRAME_MAX_BYTES);
    let frame = wires(&[(OPEN_TS, at_limit.as_str())]).concat();
    let mut capped = started(
        StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG)
            .clock(Arc::new(|| OPEN_TS)),
    );
    assert_eq!(capped.push(frame.as_bytes(), 0).messages, vec![at_limit]);

    let over_limit = "a".repeat(DEFAULT_FRAME_MAX_BYTES + 1);
    let frame = wires(&[(OPEN_TS, over_limit.as_str())]).concat();
    let mut capped = started(
        StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG)
            .clock(Arc::new(|| OPEN_TS)),
    );
    assert_eq!(
        capped.push(frame.as_bytes(), 0).terminal.unwrap().code,
        FrameTooLarge
    );

    let mut idle_default = started(
        StreamVerifierBuilder::pinned(KID, signer().verifying_key(), REQUEST_SIG)
            .stream_idle_ms(0)
            .clock(Arc::new(|| OPEN_TS)),
    );
    let frame = wires(&[(OPEN_TS, MSG_A)]).concat();
    assert_eq!(
        idle_default
            .push(frame.as_bytes(), 90_001)
            .terminal
            .unwrap()
            .code,
        Idle
    );
}
