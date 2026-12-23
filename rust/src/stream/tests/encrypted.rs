//! Frames of an encrypted stream: decrypted only after their signature
//! verified, and refused when they do not decrypt.

use std::sync::Arc;

use crate::encoding::{encode_b64url, key_id};
use crate::encryption::keys::{Secret, SessionKeys};
use crate::encryption::message;
use crate::stream::{
    StaticStreamSigner, StreamBuilder, StreamCode, StreamStep, StreamVerifierBuilder,
};
use crate::user_key::ServerSigningKey;

const TS: i64 = 1_767_225_600;
const SID: [u8; 16] = [4; 16];
const REQUEST_SIG: [u8; 64] = [5; 64];

fn keys() -> Arc<SessionKeys> {
    Arc::new(SessionKeys {
        c2s: Secret::new([1; 32]),
        s2c: Secret::new([2; 32]),
    })
}

/// One signed stream carrying `value` as its only message.
fn run(value: &str, cap: usize) -> StreamStep {
    let key = Arc::new(ServerSigningKey::from_bytes(&[3; 32]));
    let public = key.verifying_key().to_bytes();
    let kid = key_id(&public);
    let signer = StaticStreamSigner::from_shared(key, None);
    let request_sig = encode_b64url(&REQUEST_SIG);
    let sid = encode_b64url(&SID);
    let (mut builder, open) =
        StreamBuilder::open(200, &request_sig, &kid, TS, &sid, &signer).expect("open");
    let (_, frame) = builder.frame(TS, value, &signer).expect("frame");
    let mut verifier = StreamVerifierBuilder::pinned(kid, public, request_sig)
        .clock(Arc::new(|| TS))
        .frame_max_bytes(cap)
        .encrypted(keys(), REQUEST_SIG)
        .build();
    verifier
        .open(200, &[("Jack-Auth".to_owned(), open.jack_auth)])
        .expect("open header");
    verifier.push(frame.as_bytes(), 0)
}

fn sealed(seq: u64, data: &str) -> String {
    let key = message::stream_key(&keys().s2c, &REQUEST_SIG, &SID);
    message::seal_frame(&key, seq, data.as_bytes()).expect("seals")
}

#[test]
fn a_sealed_value_is_delivered_decrypted() {
    let step = run(&sealed(0, "{\"a\":1}"), 0);
    assert_eq!(step.messages, ["{\"a\":1}"]);
    assert_eq!(step.terminal, None);
}

#[test]
fn a_signed_value_that_does_not_decrypt_ends_the_stream() {
    let raw_cr = sealed(0, "{\"a\":\r1}");
    for value in [
        "{\"a\":1}".to_owned(),
        sealed(1, "{}"),
        sealed(0, ""),
        raw_cr,
    ] {
        let step = run(&value, 0);
        assert!(step.messages.is_empty());
        let failure = step.terminal.expect("terminal");
        assert_eq!(failure.code, StreamCode::EncryptionBadResponse);
    }
}

#[test]
fn the_cap_bounds_the_decrypted_value() {
    let at_cap = "x".repeat(64);
    assert_eq!(run(&sealed(0, &at_cap), 64).messages, [at_cap]);
    let over = run(&sealed(0, &"x".repeat(65)), 64);
    assert_eq!(
        over.terminal.map(|f| f.code),
        Some(StreamCode::FrameTooLarge)
    );
}

#[test]
fn an_open_stream_holds_the_frame_key_and_not_the_session() {
    let key = Arc::new(ServerSigningKey::from_bytes(&[3; 32]));
    let public = key.verifying_key().to_bytes();
    let kid = key_id(&public);
    let signer = StaticStreamSigner::from_shared(key, None);
    let request_sig = encode_b64url(&REQUEST_SIG);
    let (_, open) = StreamBuilder::open(200, &request_sig, &kid, TS, &encode_b64url(&SID), &signer)
        .expect("open");
    let session = keys();
    let mut verifier = StreamVerifierBuilder::pinned(kid, public, request_sig)
        .clock(Arc::new(|| TS))
        .encrypted(Arc::clone(&session), REQUEST_SIG)
        .build();
    assert_eq!(Arc::strong_count(&session), 2);
    verifier
        .open(200, &[("Jack-Auth".to_owned(), open.jack_auth)])
        .expect("open header");
    assert_eq!(Arc::strong_count(&session), 1);
}
