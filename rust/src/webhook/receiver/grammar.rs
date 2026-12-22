//! The grammars of the delivery headers and of the message fields
//! (spec 06 R1.3-R1.5, R3.3-R3.6, R3.18): pure predicates over text and
//! parsed JSON, with no receiver state.

use serde_json::Value;

use crate::webhook::verification::nonce::nonce_ok;
use crate::webhook::MessageKind;

/// The shortest and longest `webhook-id`, in characters (spec 06 R1.4).
const WEBHOOK_ID_LEN: std::ops::RangeInclusive<usize> = 8..=128;

/// The longest `webhook-timestamp`, in characters (spec 06 R1.5).
const TIMESTAMP_MAX_CHARS: usize = 12;

/// The number of hex characters of a subscription id (spec 06 R3.5).
const SUBSCRIPTION_ID_HEX: usize = 16;

/// The prefix of every subscription id (spec 06 R3.5).
const SUBSCRIPTION_ID_PREFIX: &str = "sub_";

/// The days of each month in a non-leap year (spec 06 R1.3).
const MONTH_DAYS: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/// Reports whether `value` matches `^[A-Za-z0-9_-]{8,128}$` (spec 06 R1.4).
pub(super) fn webhook_id_ok(value: &str) -> bool {
    WEBHOOK_ID_LEN.contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Reports whether `value` matches `^(0|[1-9][0-9]{0,11})$` (spec 06 R1.5).
pub(super) fn timestamp_ok(value: &str) -> bool {
    value == "0"
        || (!value.is_empty()
            && value.len() <= TIMESTAMP_MAX_CHARS
            && value.as_bytes()[0] != b'0'
            && value.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Reports whether `value` matches `^sub_[0-9a-f]{16}$` (spec 06 R3.5).
pub(super) fn subscription_ok(value: &str) -> bool {
    match value.strip_prefix(SUBSCRIPTION_ID_PREFIX) {
        Some(rest) => {
            rest.len() == SUBSCRIPTION_ID_HEX
                && rest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }
        None => false,
    }
}

/// Reports whether `value` matches `^[0-9]+$` (spec 06 R3.6).
pub(super) fn content_length_ok(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// Validates the field set of one parsed envelope or event occurrence
/// (spec 06 R1.3, R3.18).
///
/// An `EventOccurrence` needs the four required members, a `gap` needs
/// `cursor` a string or `null`, a `terminated` needs an `error` object with an
/// integer `code` and a string `message` and an optional object `data`, and a
/// `verification` needs a challenge matching the nonce rule of R5.3. Members
/// outside the shape are ignored.
pub(super) fn fields_ok(kind: Option<MessageKind>, message: &Value) -> bool {
    match kind {
        Some(MessageKind::Verification) => message
            .get("challenge")
            .and_then(Value::as_str)
            .is_some_and(nonce_ok),
        Some(MessageKind::Gap) => {
            matches!(message.get("cursor"), Some(Value::String(_) | Value::Null))
        }
        Some(MessageKind::Terminated) => terminated_ok(message),
        Some(MessageKind::Event) | None => event_ok(message),
    }
}

/// Validates one `terminated` envelope (spec 06 R1.3).
fn terminated_ok(message: &Value) -> bool {
    let Some(error) = message.get("error") else {
        return false;
    };
    if !error.is_object() {
        return false;
    }
    let Some(code) = error.get("code") else {
        return false;
    };
    if !is_integer(code) || error.get("message").and_then(Value::as_str).is_none() {
        return false;
    }
    match error.get("data") {
        None => true,
        Some(data) => data.is_object(),
    }
}

/// Validates one `EventOccurrence` (spec 06 R1.3).
fn event_ok(message: &Value) -> bool {
    if !message.get("data").is_some_and(Value::is_object) {
        return false;
    }
    if let Some(cursor) = message.get("cursor") {
        if !(cursor.is_string() || cursor.is_null()) {
            return false;
        }
    }
    let Some(event_id) = message.get("eventId").and_then(Value::as_str) else {
        return false;
    };
    let Some(name) = message.get("name").and_then(Value::as_str) else {
        return false;
    };
    let Some(timestamp) = message.get("timestamp").and_then(Value::as_str) else {
        return false;
    };
    !event_id.is_empty() && !name.is_empty() && is_iso_timestamp(timestamp)
}

/// Reports whether `value` is a JSON number with no fractional part, the
/// `Number.isInteger` check of the `terminated` envelope (spec 06 R1.3).
fn is_integer(value: &Value) -> bool {
    match value {
        Value::Number(number) => {
            number.as_i64().is_some()
                || number.as_u64().is_some()
                || number.as_f64().is_some_and(|float| float.fract() == 0.0)
        }
        _ => false,
    }
}

/// Reports whether `value` is the RFC 3339 profile of an occurrence timestamp
/// (spec 06 R1.3).
///
/// The form is `YYYY-MM-DDThh:mm:ss` with an optional fractional part and a
/// mandatory `Z`, `+hh:mm` or `-hh:mm` zone; calendar and clock ranges are
/// checked by arithmetic, including leap days, so `not-a-date`,
/// `2026-02-30T00:00:00Z`, `2026-01-01` and `2026-01-01T00:00:00` are all
/// invalid.
fn is_iso_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    if !digits(&bytes[0..4])
        || bytes[4] != b'-'
        || !digits(&bytes[5..7])
        || bytes[7] != b'-'
        || !digits(&bytes[8..10])
        || bytes[10] != b'T'
        || !digits(&bytes[11..13])
        || bytes[13] != b':'
        || !digits(&bytes[14..16])
        || bytes[16] != b':'
        || !digits(&bytes[17..19])
    {
        return false;
    }
    let mut index = 19;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == start {
            return false;
        }
    }
    let zone = &bytes[index..];
    let zone_ok = match zone.len() {
        1 => zone[0] == b'Z',
        6 => {
            (zone[0] == b'+' || zone[0] == b'-')
                && zone[3] == b':'
                && digits(&zone[1..3])
                && digits(&zone[4..6])
                && two(&zone[1..3]) <= 23
                && two(&zone[4..6]) <= 59
        }
        _ => false,
    };
    if !zone_ok {
        return false;
    }
    let year = four(&bytes[0..4]);
    let month = two(&bytes[5..7]);
    let day = two(&bytes[8..10]);
    let hour = two(&bytes[11..13]);
    let minute = two(&bytes[14..16]);
    let second = two(&bytes[17..19]);
    if !(1..=12).contains(&month) {
        return false;
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let month_days = if month == 2 && leap {
        29
    } else {
        MONTH_DAYS[(month - 1) as usize]
    };
    if !(1..=month_days).contains(&day) {
        return false;
    }
    hour <= 23 && minute <= 59 && second <= 59
}

/// Reports whether every byte is an ASCII decimal digit (spec 06 R1.3).
fn digits(bytes: &[u8]) -> bool {
    bytes.iter().all(u8::is_ascii_digit)
}

/// Reads two decimal digits (spec 06 R1.3).
fn two(bytes: &[u8]) -> u32 {
    u32::from(bytes[0] - b'0') * 10 + u32::from(bytes[1] - b'0')
}

/// Reads four decimal digits (spec 06 R1.3).
fn four(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |value, byte| value * 10 + u32::from(byte - b'0'))
}
