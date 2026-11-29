//! Options tests: the 3.8 defaults, the 3.2 minimum and the 3.5 grant.

use crate::server::stream::{StreamLimits, StreamOptions};
use crate::stream::{
    DEFAULT_FRAME_MAX_BYTES, DEFAULT_MAX_CONCURRENT_STREAMS, DEFAULT_MAX_STREAM_DURATION_MS,
    MIN_FRAME_MAX_BYTES,
};

#[test]
fn builder_setters_resolve_limits_and_heartbeat() {
    let options = StreamOptions::default()
        .with_frame_max_bytes(2048)
        .with_max_concurrent_streams(7)
        .with_max_stream_duration_ms(9000)
        .with_heartbeat_ms(Some(123));
    let limits = options.limits(30);
    assert_eq!(limits.frame_max_bytes, 2048);
    assert_eq!(limits.max_concurrent_streams, 7);
    assert_eq!(limits.max_stream_duration_ms, 9000);
    assert_eq!(limits.heartbeat_ms, 123);
    assert_eq!(options.granted_heartbeat_ms(30), 123);
}

#[test]
fn stream_limits_constructor_preserves_resolved_values() {
    let limits = StreamLimits::new(2048, 7, 9000, 123);
    assert_eq!(limits.frame_max_bytes, 2048);
    assert_eq!(limits.max_concurrent_streams, 7);
    assert_eq!(limits.max_stream_duration_ms, 9000);
    assert_eq!(limits.heartbeat_ms, 123);
}

#[test]
fn heartbeat_setter_none_grants_ceiling() {
    let options = StreamOptions::default().with_heartbeat_ms(None);
    assert_eq!(options.limits(30).heartbeat_ms, 15_000);
}

#[test]
fn default_options_are_the_38_table() {
    let defaults = StreamOptions::default();
    assert_eq!(defaults.frame_max_bytes, 1_048_576);
    assert_eq!(defaults.max_concurrent_streams, 4);
    assert_eq!(defaults.max_stream_duration_ms, 3_600_000);
    assert_eq!(defaults.heartbeat_ms, None);
    assert_eq!(DEFAULT_FRAME_MAX_BYTES, 1_048_576);
    assert_eq!(DEFAULT_MAX_CONCURRENT_STREAMS, 4);
    assert_eq!(DEFAULT_MAX_STREAM_DURATION_MS, 3_600_000);
    assert_eq!(MIN_FRAME_MAX_BYTES, 1024);
}

#[test]
fn default_limits_apply_the_spec_defaults() {
    let limits = StreamOptions::default().limits(30);
    assert_eq!(limits.frame_max_bytes, 1_048_576);
    assert_eq!(limits.max_concurrent_streams, 4);
    assert_eq!(limits.max_stream_duration_ms, 3_600_000);
    assert_eq!(limits.heartbeat_ms, 15_000);
}

#[test]
fn zero_means_the_default() {
    let options = StreamOptions::default()
        .with_frame_max_bytes(0)
        .with_max_concurrent_streams(0)
        .with_max_stream_duration_ms(0);
    assert_eq!(options.limits(30), StreamOptions::default().limits(30));
}

#[test]
fn frame_cap_below_1024_is_raised() {
    let options = StreamOptions::default().with_frame_max_bytes(10);
    assert_eq!(options.limits(30).frame_max_bytes, MIN_FRAME_MAX_BYTES);
    let at_minimum = StreamOptions::default().with_frame_max_bytes(1024);
    assert_eq!(at_minimum.limits(30).frame_max_bytes, 1024);
    let above = StreamOptions::default().with_frame_max_bytes(2048);
    assert_eq!(above.limits(30).frame_max_bytes, 2048);
}

#[test]
fn heartbeat_grant_is_floor_of_w_times_500() {
    assert_eq!(StreamOptions::default().granted_heartbeat_ms(30), 15_000);
    assert_eq!(StreamOptions::default().granted_heartbeat_ms(1), 500);
    assert_eq!(StreamOptions::default().granted_heartbeat_ms(120), 60_000);
    assert_eq!(StreamOptions::default().granted_heartbeat_ms(0), 15_000);
    assert_eq!(StreamOptions::default().granted_heartbeat_ms(-7), 15_000);
    assert_eq!(StreamOptions::default().limits(1).heartbeat_ms, 500);
}

#[test]
fn heartbeat_suggestion_is_clamped_or_honoured() {
    let clamping = StreamOptions::default().with_heartbeat_ms(Some(99_999));
    assert_eq!(clamping.granted_heartbeat_ms(30), 15_000);
    assert_eq!(clamping.limits(30).heartbeat_ms, 15_000);
    let honoured = StreamOptions::default().with_heartbeat_ms(Some(100));
    assert_eq!(honoured.granted_heartbeat_ms(30), 100);
    assert_eq!(honoured.limits(30).heartbeat_ms, 100);
}
