use super::*;
use crate::server::stream::StreamOptions;

struct TwoChunkSource(usize);

impl ChunkSource for TwoChunkSource {
    fn next_chunk(&mut self, _deadline: Option<Instant>) -> ChunkOutcome {
        if self.0 == 2 {
            return ChunkOutcome::End;
        }
        self.0 += 1;
        ChunkOutcome::Data(Bytes::from_static(b"data: {\"ok\":true}\n\n"))
    }
}

#[test]
fn pump_blocked_capacity_one_send_observes_duration_and_releases_slot() {
    use crate::user_key::ServerSigningKey;

    let registry = Arc::new(StreamRegistry::new());
    let slot = registry.try_acquire("identity", 1).expect("slot");
    let (tx, _body) = Channel::<Bytes, std::convert::Infallible>::new(1);
    let seed = [
        0xcc, 0x9e, 0x39, 0xe8, 0x30, 0xa4, 0x3e, 0x09, 0xc6, 0x37, 0x2b, 0x14, 0x85, 0x2e, 0xf8,
        0x0a, 0x2b, 0xb8, 0xe7, 0xb1, 0xaa, 0x4c, 0x04, 0xbf, 0x07, 0x6f, 0x33, 0xe0, 0xaa, 0xd2,
        0xc9, 0x01,
    ];
    let concrete_signer = Arc::new(StaticStreamSigner::new(
        ServerSigningKey::from_bytes(&seed),
        None,
    ));
    let signer: Arc<dyn StreamSigner> = concrete_signer.clone();
    let open = StreamBuilder::open(
        200,
        "OsOug0yCJZPIkJ5Huk2UcIxlstzaz4b22EBRHfQHO0YgoHkDflI7kNPpSGO4HzueDASfxlEQRL1Kt45PN0pfBw",
        "wltl591LbtvQV2vee3U5IpVRhqVxpnEeuh1NZh_mL88",
        1_767_225_600,
        "q9nUNYuH-Xf_cgJBVu4_Dg",
        concrete_signer.as_ref(),
    )
    .expect("static signer creates a valid open header")
    .1;
    let limits = StreamLimits {
        max_stream_duration_ms: 30,
        ..StreamOptions::default().limits(30)
    };
    let cancellation = Arc::new(AtomicBool::new(false));
    let work = StreamWork {
        inner: Box::new(TwoChunkSource(0)),
        sid: "q9nUNYuH-Xf_cgJBVu4_Dg".to_string(),
        open_sig: open.sig,
        open_ts: 1_767_225_600,
        limits,
        request_id: None,
        method: "GET".to_string(),
        cutoff: Box::new(|| None),
        signer,
        clock: Arc::new(|| 1_767_225_600),
        release: None,
        slot,
        cancellation: Arc::clone(&cancellation),
        frame_key: None,
    };
    let (completed_tx, completed_rx) = std::sync::mpsc::channel();
    let pump_thread = std::thread::spawn(move || {
        pump(work, tx);
        let _ = completed_tx.send(());
    });

    completed_rx
        .recv_timeout(Duration::from_millis(250))
        .expect("pump must stop at the duration despite the undrained response");
    pump_thread.join().expect("pump thread must finish");
    assert!(
        cancellation.load(Ordering::SeqCst),
        "pump must cancel the request"
    );
    assert_eq!(registry.active("identity"), 0, "pump must release its slot");
}

#[test]
fn blocked_capacity_one_send_is_bounded_by_cutoff() {
    let registry = Arc::new(StreamRegistry::new());
    let slot = registry.try_acquire("identity", 1).expect("slot");
    let (mut tx, _body) = Channel::<Bytes, std::convert::Infallible>::new(1);
    block_on(tx.send_data(Bytes::from_static(b"occupies capacity"))).expect("first frame fits");
    let now = Instant::now();
    let cutoff = now;
    let duration = now + Duration::from_secs(60);
    let deadline = earliest_deadline(now, MAX_WAKE_MS, Some(duration), Some(cutoff));
    assert_eq!(deadline, cutoff, "cutoff must bound a blocked send");
    assert!(block_on_until_or_cancelled(
        tx.send_data(Bytes::from_static(b"blocked")),
        deadline,
        &AtomicBool::new(false),
    )
    .is_none());
    drop(slot);
    assert_eq!(registry.active("identity"), 0);
}
#[test]
fn final_end_send_is_bounded_and_slot_releases_with_full_channel() {
    let registry = Arc::new(StreamRegistry::new());
    let slot = registry.try_acquire("identity", 1).expect("slot");
    let (mut tx, _body) = Channel::<Bytes, std::convert::Infallible>::new(1);
    block_on(tx.send_data(Bytes::from_static(b"occupies capacity"))).expect("first frame fits");

    let started = Instant::now();
    send_final_end(
        &mut tx,
        Bytes::from_static(b"final end"),
        Duration::from_millis(30),
        &AtomicBool::new(false),
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the wait is bounded by the grace"
    );
    drop(slot);
    assert_eq!(registry.active("identity"), 0);
}

/// Pump input over a fixed signer; `inner` and the duration vary per test.
fn pump_work(inner: Box<dyn ChunkSource>, max_stream_duration_ms: u64) -> StreamWork {
    let sid = "q9nUNYuH-Xf_cgJBVu4_Dg";
    let signer = Arc::new(StaticStreamSigner::new(
        crate::user_key::ServerSigningKey::from_bytes(&[7u8; 32]),
        None,
    ));
    let open = StreamBuilder::open(
        200,
        "OsOug0yCJZPIkJ5Huk2UcIxlstzaz4b22EBRHfQHO0YgoHkDflI7kNPpSGO4HzueDASfxlEQRL1Kt45PN0pfBw",
        "wltl591LbtvQV2vee3U5IpVRhqVxpnEeuh1NZh_mL88",
        1_767_225_600,
        sid,
        signer.as_ref(),
    )
    .expect("static signer creates a valid open header")
    .1;
    StreamWork {
        inner,
        sid: sid.to_string(),
        open_sig: open.sig,
        open_ts: 1_767_225_600,
        limits: StreamLimits {
            max_stream_duration_ms,
            ..StreamOptions::default().limits(30)
        },
        request_id: None,
        method: "GET".to_string(),
        cutoff: Box::new(|| None),
        signer,
        clock: Arc::new(|| 1_767_225_600),
        release: None,
        slot: Arc::new(StreamRegistry::new())
            .try_acquire("identity", 1)
            .expect("slot"),
        cancellation: Arc::new(AtomicBool::new(false)),
        frame_key: None,
    }
}

/// Everything a reader receives when it stalls for `stall` before its first read.
fn read_after_stall(work: StreamWork, stall: Duration) -> String {
    let (tx, mut body) = Channel::<Bytes, std::convert::Infallible>::new(1);
    let pump_thread = std::thread::spawn(move || pump(work, tx));
    std::thread::sleep(stall);
    let mut received = Vec::new();
    while let Some(Ok(frame)) = block_on(body.frame()) {
        if let Ok(data) = frame.into_data() {
            received.extend_from_slice(&data);
        }
    }
    pump_thread.join().expect("pump thread must finish");
    String::from_utf8(received).expect("the wire is UTF-8")
}

#[test]
fn a_reader_slower_than_the_wake_window_loses_no_frame() {
    let work = pump_work(Box::new(TwoChunkSource(0)), 60_000);
    let wire = read_after_stall(work, Duration::from_millis(3 * MAX_WAKE_MS));
    assert_eq!(wire.matches("data: {\"ok\":true}").count(), 2, "{wire}");
    assert_eq!(wire.matches("event: jack-end").count(), 1, "{wire}");
}

/// Two chunks, then silence until the deadline of every read.
struct SilentAfterTwo(TwoChunkSource);

impl ChunkSource for SilentAfterTwo {
    fn next_chunk(&mut self, deadline: Option<Instant>) -> ChunkOutcome {
        match self.0.next_chunk(deadline) {
            ChunkOutcome::End => {
                if let Some(deadline) = deadline {
                    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                }
                ChunkOutcome::Timeout
            }
            outcome => outcome,
        }
    }
}

#[test]
fn frames_blocked_at_the_duration_still_get_the_final_grace() {
    let work = pump_work(Box::new(SilentAfterTwo(TwoChunkSource(0))), 2_000);
    let wire = read_after_stall(work, Duration::from_millis(2_300));
    assert_eq!(wire.matches("data: {\"ok\":true}").count(), 2, "{wire}");
    assert_eq!(wire.matches("event: jack-end").count(), 1, "{wire}");
}

/// One event, then a failed body.
struct FailingSource(bool);

impl ChunkSource for FailingSource {
    fn next_chunk(&mut self, _deadline: Option<Instant>) -> ChunkOutcome {
        if std::mem::replace(&mut self.0, true) {
            return ChunkOutcome::Error;
        }
        ChunkOutcome::Data(Bytes::from_static(b"data: {\"ok\":true}\n\n"))
    }
}

/// 2.16: the client of a failed handler must see a cut stream, not a complete one.
#[test]
fn a_failed_handler_body_gets_no_end_frame() {
    let work = pump_work(Box::new(FailingSource(false)), 60_000);
    let wire = read_after_stall(work, Duration::ZERO);
    assert_eq!(wire.matches("data: {\"ok\":true}").count(), 1, "{wire}");
    assert!(!wire.contains("jack-end"), "{wire}");
}

/// 5.1: once the key store is unusable nothing more is signed, although a cutoff far away
/// was known before.
#[test]
fn an_unusable_key_store_stops_the_stream_unsigned() {
    let mut work = pump_work(Box::new(SilentAfterTwo(TwoChunkSource(0))), 60_000);
    let reads = std::sync::atomic::AtomicUsize::new(0);
    work.cutoff = Box::new(move || {
        let known = reads.fetch_add(1, Ordering::SeqCst) < 4;
        Some(if known {
            1_767_225_600 + 3_600
        } else {
            UNUSABLE_KEY_CUTOFF
        })
    });
    let wire = read_after_stall(work, Duration::ZERO);
    assert_eq!(wire.matches("data: {\"ok\":true}").count(), 2, "{wire}");
    assert!(!wire.contains("jack-end"), "{wire}");
}

struct EmptySource;

impl ChunkSource for EmptySource {
    fn next_chunk(&mut self, _deadline: Option<Instant>) -> ChunkOutcome {
        ChunkOutcome::End
    }
}

#[test]
fn pump_keeps_its_sender_until_the_end_frame_is_taken() {
    use crate::user_key::ServerSigningKey;

    let registry = Arc::new(StreamRegistry::new());
    let slot = registry.try_acquire("identity", 1).expect("slot");
    let (tx, mut body) = Channel::<Bytes, std::convert::Infallible>::new(1);
    let seed = [7u8; 32];
    let concrete_signer = Arc::new(StaticStreamSigner::new(
        ServerSigningKey::from_bytes(&seed),
        None,
    ));
    let signer: Arc<dyn StreamSigner> = concrete_signer.clone();
    let open = StreamBuilder::open(
        200,
        "OsOug0yCJZPIkJ5Huk2UcIxlstzaz4b22EBRHfQHO0YgoHkDflI7kNPpSGO4HzueDASfxlEQRL1Kt45PN0pfBw",
        "wltl591LbtvQV2vee3U5IpVRhqVxpnEeuh1NZh_mL88",
        1_767_225_600,
        "q9nUNYuH-Xf_cgJBVu4_Dg",
        concrete_signer.as_ref(),
    )
    .expect("static signer creates a valid open header")
    .1;
    let limits = StreamLimits {
        max_stream_duration_ms: 60_000,
        ..StreamOptions::default().limits(30)
    };
    let work = StreamWork {
        inner: Box::new(EmptySource),
        sid: "q9nUNYuH-Xf_cgJBVu4_Dg".to_string(),
        open_sig: open.sig,
        open_ts: 1_767_225_600,
        limits,
        request_id: None,
        method: "GET".to_string(),
        cutoff: Box::new(|| None),
        signer,
        clock: Arc::new(|| 1_767_225_600),
        release: None,
        slot,
        cancellation: Arc::new(AtomicBool::new(false)),
        frame_key: None,
    };
    let (completed_tx, completed_rx) = std::sync::mpsc::channel();
    let pump_thread = std::thread::spawn(move || {
        pump(work, tx);
        let _ = completed_tx.send(());
    });

    // The end frame sits in the queue untaken: dropping the sender now is the window in
    // which a polling reader can miss it, so the pump must still hold the sender.
    assert!(
        completed_rx
            .recv_timeout(Duration::from_millis(300))
            .is_err(),
        "the pump must not drop its sender while the end frame is still queued"
    );
    let mut delivered = 0usize;
    while let Some(Ok(frame)) = block_on(body.frame()) {
        if frame.into_data().is_ok_and(|data| data.has_remaining()) {
            delivered += 1;
        }
    }
    assert_eq!(delivered, 1, "the end frame reaches the reader");
    completed_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the pump finishes once the reader took everything");
    pump_thread.join().expect("pump thread must finish");
    assert_eq!(registry.active("identity"), 0, "pump must release its slot");
}

#[test]
fn blocked_capacity_one_send_stops_on_cancellation() {
    let (mut tx, _body) = Channel::<Bytes, std::convert::Infallible>::new(1);
    block_on(tx.send_data(Bytes::from_static(b"occupies capacity"))).expect("first frame fits");
    let cancellation = AtomicBool::new(true);
    assert!(block_on_until_or_cancelled(
        tx.send_data(Bytes::from_static(b"blocked")),
        Instant::now() + Duration::from_secs(60),
        &cancellation,
    )
    .is_none());
}
