//! The shared vectors of `spec/fixtures/candidate/session-encryption-vectors.json`
//! against the codec, without HTTP.

use std::sync::Arc;

use serde_json::Value;

use super::keys::{x25519, x25519_public, Secret, Transcript};
use super::message::{self, Direction, ResponseContext, ResponseError};
use super::{SessionLimits, SessionLimitsError};
use crate::encoding::{decode_b64url, encode_b64url};

const VECTORS: &str =
    include_str!("../../../../spec/fixtures/candidate/session-encryption-vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("vector file is JSON")
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name]
        .as_str()
        .unwrap_or_else(|| panic!("member {name}"))
}

fn bytes(value: &Value, name: &str) -> Vec<u8> {
    decode_b64url(text(value, name)).expect("canonical base64url")
}

fn fixed<const N: usize>(value: &Value, name: &str) -> [u8; N] {
    bytes(value, name).try_into().expect("vector length")
}

fn secret(value: &Value, name: &str) -> Secret {
    Secret::new(fixed(value, name))
}

fn cases<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    let list = value[name].as_array().expect("case list");
    assert!(!list.is_empty(), "{name} is empty");
    list
}

fn pairs(value: &Value) -> Vec<(String, String)> {
    value["headers"]
        .as_array()
        .expect("headers")
        .iter()
        .map(|p| {
            let at = |i: usize| p[i].as_str().expect("header string").to_owned();
            (at(0), at(1))
        })
        .collect()
}

#[test]
fn key_schedule() {
    let v = vectors();
    let s = &v["session"];
    let client = secret(s, "client_private");
    let server = secret(s, "server_private");
    let client_public = x25519_public(&client);
    let server_public = x25519_public(&server);
    assert_eq!(client_public, fixed::<32>(s, "client_public"));
    assert_eq!(server_public, fixed::<32>(s, "server_public"));
    let shared = x25519(&client, &server_public).expect("shared secret");
    assert_eq!(shared.bytes(), &fixed::<32>(s, "shared"));
    let other = x25519(&server, &client_public).expect("shared secret");
    assert_eq!(other.bytes(), shared.bytes());
    let sid = fixed(s, "sid");
    let transcript = Transcript {
        aud: text(s, "aud"),
        client_kid: text(s, "client_kid"),
        request_sig: text(s, "request_sig"),
        client_public: &client_public,
        server_public: &server_public,
        sid: &sid,
    };
    assert_eq!(transcript.text(), text(s, "transcript"));
    let keys = transcript.derive(&shared);
    assert_eq!(keys.c2s.bytes(), &fixed::<32>(s, "k_c2s"));
    assert_eq!(keys.s2c.bytes(), &fixed::<32>(s, "k_s2c"));
}

#[test]
fn low_order_keys_are_rejected() {
    let v = vectors();
    let private = secret(&v["session"], "client_private");
    for encoded in cases(&v, "rejected_public_keys") {
        let peer: [u8; 32] = decode_b64url(encoded.as_str().expect("key"))
            .expect("base64url")
            .try_into()
            .expect("32 bytes");
        assert!(x25519(&private, &peer).is_none(), "{encoded}");
    }
}

#[test]
fn plaintext_vectors() {
    for case in cases(&vectors(), "plaintext") {
        let plain = bytes(case, "plaintext");
        for (direction, member) in [
            (Direction::Request, "request"),
            (Direction::Response, "response"),
        ] {
            let valid = case[member].as_bool().expect("verdict");
            let decoded = message::decode_plaintext(&plain, direction);
            assert_eq!(decoded.is_some(), valid, "{} {member}", case["name"]);
        }
    }
}

#[test]
fn request_vectors() {
    let v = vectors();
    let s = &v["session"];
    let c2s = secret(s, "k_c2s");
    let sid: [u8; 16] = fixed(s, "sid");
    for case in cases(&v["request"], "seal") {
        let envelope = message::seal_request(
            &c2s,
            &sid,
            &fixed(case, "mid"),
            text(case, "method"),
            text(case, "target"),
            &bytes(case, "plaintext"),
        )
        .expect("seals");
        assert_eq!(encode_b64url(&envelope), text(case, "envelope"));
    }
    for case in cases(&v["request"], "open") {
        let name = &case["name"];
        let envelope = bytes(case, "envelope");
        let (method, target) = (text(case, "method"), text(case, "target"));
        // Steps 2-4 of section 6 for one known session.
        let outcome = match message::request_sid(method, &envelope) {
            None => Err("invalid_request"),
            Some(found) if found != sid => Err("encryption_session_unknown"),
            Some(_) => {
                message::open_request(&c2s, method, target, &envelope).ok_or("decryption_failed")
            }
        }
        .and_then(|plain| {
            message::decode_plaintext(&plain, Direction::Request)
                .map(|m| (m.headers, m.body.to_vec()))
                .ok_or("decryption_failed")
        });
        match (case.get("error"), outcome) {
            (Some(code), Err(got)) => assert_eq!(code.as_str(), Some(got), "{name}"),
            (None, Ok((headers, body))) => {
                assert_eq!(headers, pairs(case), "{name}");
                assert_eq!(body, bytes(case, "body"), "{name}");
            }
            (want, got) => panic!("{name}: want {want:?}, got {:?}", got.map(|(h, _)| h)),
        }
    }
}

#[test]
fn response_vectors() {
    let v = vectors();
    let s = &v["session"];
    let s2c = secret(s, "k_s2c");
    let sid: [u8; 16] = fixed(s, "sid");
    let status = |case: &Value| u16::try_from(case["status"].as_u64().expect("status")).unwrap();
    for case in cases(&v["response"], "seal") {
        let envelope = message::seal_response(
            &s2c,
            &sid,
            &fixed(case, "rid"),
            &fixed(case, "request_sig"),
            status(case),
            &bytes(case, "plaintext"),
        )
        .expect("seals");
        assert_eq!(encode_b64url(&envelope), text(case, "envelope"));
    }
    for case in cases(&v["response"], "open") {
        let name = &case["name"];
        let outcome = message::open_response(
            &s2c,
            &sid,
            &fixed(case, "request_sig"),
            status(case),
            &bytes(case, "envelope"),
        )
        .map_err(|e| match e {
            ResponseError::Plaintext => "encryption_plaintext_response",
            ResponseError::Bad => "encryption_bad_response",
        })
        .and_then(|plain| {
            message::decode_plaintext(&plain, Direction::Response)
                .map(|m| (m.headers, m.body.to_vec()))
                .ok_or("encryption_bad_response")
        });
        match (case.get("error"), outcome) {
            (Some(code), Err(got)) => assert_eq!(code.as_str(), Some(got), "{name}"),
            (None, Ok((headers, body))) => {
                assert_eq!(headers, pairs(case), "{name}");
                assert_eq!(body, bytes(case, "body"), "{name}");
            }
            (want, got) => panic!("{name}: want {want:?}, got {:?}", got.map(|(h, _)| h)),
        }
    }
}

#[test]
fn stream_vectors() {
    let v = vectors();
    let stream = &v["stream"];
    let s2c = secret(&v["session"], "k_s2c");
    let request_sig = fixed(stream, "request_sig");
    let stream_sid = fixed(stream, "stream_sid");
    let context = ResponseContext {
        keys: Arc::new(super::keys::SessionKeys {
            c2s: secret(&v["session"], "k_c2s"),
            s2c,
        }),
        sid: fixed(&v["session"], "sid"),
        request_sig,
    };
    let key = context.stream_key(&stream_sid);
    assert_eq!(key.bytes(), &fixed::<32>(stream, "key"));
    for case in cases(stream, "seal") {
        let seq = case["seq"].as_u64().expect("seq");
        let data = bytes(case, "data");
        let wire = message::seal_frame(&key, seq, &data).expect("seals");
        assert_eq!(wire, text(case, "wire"), "seq {seq}");
        assert_eq!(wire.len(), message::encoded_frame_len(data.len()));
        assert_eq!(message::open_frame(&key, seq, &wire), Some(data));
    }
    for case in cases(stream, "open_errors") {
        let seq = case["seq"].as_u64().expect("seq");
        assert_eq!(
            message::open_frame(&key, seq, text(case, "wire")),
            None,
            "{}",
            case["name"]
        );
    }
}

#[test]
fn sender_refuses_what_a_receiver_would_reject() {
    let pair = |n: &str, v: &str| (n.to_owned(), v.to_owned());
    let refused = [
        vec![pair("mcp-name", "a\r\nb")],
        vec![pair("mcp-name", " a")],
        vec![pair("mcp-", "a")],
        vec![pair("content-type", "application/json")],
        vec![pair("mcp-name", "a"), pair("mcp-name", "a")],
        vec![pair("mcp-name", &"a".repeat(message::MAX_HEADER_BLOCK))],
    ];
    for headers in refused {
        let encoded = message::encode_plaintext(&headers, b"{}", Direction::Request);
        assert!(encoded.is_none(), "{:?}", headers[0].0);
    }
}

#[test]
fn session_limit_ranges() {
    assert_eq!(
        SessionLimits::default(),
        SessionLimits::new(3600, 8, 4096).unwrap()
    );
    for (lifetime, per_key, total) in [(0, 1, 1), (3601, 1, 1), (1, 0, 1), (1, 1, 0)] {
        assert_eq!(
            SessionLimits::new(lifetime, per_key, total),
            Err(SessionLimitsError)
        );
    }
}

#[test]
fn secrets_never_print() {
    let secret = Secret::new([0xAB; 32]);
    assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
}
