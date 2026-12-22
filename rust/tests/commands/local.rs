//! The call itself, `keygen` and `bootstrap`.

use std::io;

use serde_json::Value;

use mcp_jack::encoding::{decode_b64url_fixed, encode_b64url, key_id};
use mcp_jack::user_key::ClientSigningKey;

use super::*;

#[test]
fn names_and_help() {
    let names = mcp_jack::commands::names();
    assert_eq!(names.len(), 20);
    assert_eq!(names[0], "keygen");
    for args in [["help"], ["--help"]] {
        let text = run(&args).ok();
        assert!(text.starts_with("jack keygen server|user"));
        assert!(text.ends_with("before a nonce or server-key command.\n"));
    }
}

#[test]
fn the_program_label() {
    let help = ["help".to_owned()];
    for (label, shown) in [("", "jack"), ("my host jack", "my host jack"), ("x", "x")] {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(mcp_jack::commands::run(&help, label, &mut out, &mut err), 0);
        assert!(out.starts_with(format!("{shown} keygen").as_bytes()));
    }
    let long = "a".repeat(65);
    for label in [" jack", "jack ", "ja\nck", "джек", long.as_str()] {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            mcp_jack::commands::run(&help, label, &mut out, &mut err),
            1,
            "{label:?}"
        );
        assert!(out.is_empty());
        assert_eq!(err, format!("jack: {USAGE}\n").as_bytes(), "{label:?}");
    }
}

struct Closed;

impl io::Write for Closed {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

#[test]
fn a_failing_stream_is_a_local_failure() {
    let mut err = Vec::new();
    let help = ["help".to_owned()];
    assert_eq!(
        mcp_jack::commands::run(&help, "jack", &mut Closed, &mut err),
        1
    );
    assert_eq!(err, format!("jack: {CONFIG}\n").as_bytes());
    // A failing diagnostic stream still yields the status.
    assert_eq!(
        mcp_jack::commands::run(&[], "jack", &mut Closed, &mut Closed),
        1
    );
}

#[test]
fn keygen_writes_both_files() {
    let box_ = Sandbox::new();
    for role in ["server", "user"] {
        let (secret, public) = (
            box_.path(&format!("{role}.seed")),
            box_.path(&format!("{role}.public")),
        );
        let args = ["keygen", role, "--secret", &secret, "--public", &public];
        assert_eq!(run(&args).ok(), "");
        let seed = box_.read(&format!("{role}.seed"));
        assert_eq!(seed.len(), 32);
        let key = ClientSigningKey::from_seed(&seed).unwrap();
        let text = String::from_utf8(box_.read(&format!("{role}.public"))).unwrap();
        let x = encode_b64url(&key.public_key());
        let expected = if role == "server" {
            format!(
                r#"{{"server_public_key":"{x}","server_kid":"{}"}}"#,
                key.kid()
            )
        } else {
            format!(
                r#"{{"crv":"Ed25519","kid":"{}","kty":"OKP","type":"user-key/public","v":1,"x":"{x}"}}"#,
                key.kid()
            )
        };
        assert_eq!(text, expected);
        // Nothing is overwritten.
        run(&args).fails(CONFIG);
        assert_eq!(box_.read(&format!("{role}.seed")), seed);
    }
    let fresh = box_.path("fresh");
    run(&["keygen", "user", "--secret", &fresh, "--public", &fresh]).fails(CONFIG);
    assert!(!box_.exists("fresh"));
    let taken = box_.write("taken", b"kept");
    run(&["keygen", "user", "--secret", &taken, "--public", &fresh]).fails(CONFIG);
    assert!(!box_.exists("fresh"));
    assert_eq!(box_.read("taken"), b"kept");
}

#[test]
fn bootstrap_writes_state_and_invite() {
    let box_ = Sandbox::new();
    let (state, invite) = (box_.path("state"), box_.path("invite"));
    let args = ["bootstrap", "--state", &state, "--invite-file", &invite];
    assert_eq!(run(&args).ok(), "");
    let code = String::from_utf8(box_.read("invite")).unwrap();
    assert_eq!(code.len(), 43);
    decode_b64url_fixed(&code, 32).unwrap();
    let text = String::from_utf8(box_.read("state")).unwrap();
    let document: Value = serde_json::from_str(&text).unwrap();
    let record = &document["invites"][0];
    let created = record["created_at"].as_i64().unwrap();
    let id = mcp_jack::signing::invite_id(&code).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"version":1,"keys":[],"invites":[{{"invite_id":"{id}","admin":true,"created_by":"bootstrap","created_at":{created},"expires_at":{}}}]}}"#,
            created + 900
        )
    );
    assert_ne!(id, key_id(code.as_bytes()));
    assert!(!box_.exists("state.owner"));

    // An existing state file is kept and no invite is left behind.
    let other = box_.path("other");
    run(&["bootstrap", "--state", &state, "--invite-file", &other]).fails(CONFIG);
    assert!(!box_.exists("other") && !box_.exists("state.owner"));
    assert_eq!(box_.read("state"), text.as_bytes());

    // Another owner: nothing is made and its marker stays.
    let fresh = box_.path("fresh");
    box_.write("fresh.owner", b"jack owner\n");
    run(&["bootstrap", "--state", &fresh, "--invite-file", &other]).fails(CONFIG);
    assert!(!box_.exists("fresh") && box_.exists("fresh.owner"));
}
