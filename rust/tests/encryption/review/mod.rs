//! What a client does with an application's own refusal, a server that changed
//! its mode, and the calls that stay in the clear.

use serde_json::json;

use mcp_jack::client::transport::{OpenStreamResult, Transport};
use mcp_jack::client::ClientEra;
use mcp_jack::encoding::encode_b64url;
use mcp_jack::encryption::Encryption;

use super::harness::*;

#[test]
fn an_applications_own_session_unknown_is_not_resent() {
    let server = Server::start(Options::mode(Encryption::Required));
    let probe = Probe::new();
    let transport = server.transport(probe.clone(), Encryption::Required);
    let request = call(&server.url(), "svc.conflict", false);
    let response = transport.round_trip(request.clone()).expect("answer");
    assert_eq!(response.status, 409);
    let OpenStreamResult::Response(response) = transport.open_stream(request).expect("answer")
    else {
        panic!("a stream");
    };
    assert_eq!(response.status, 409);
    // One execution per call, one opening for both.
    assert_eq!(server.handled().len(), 2);
    assert_eq!(probe.sent().len(), 3);
}

#[test]
fn a_server_that_now_requires_encryption_is_asked_again() {
    for stream in [false, true] {
        let server = Server::start(Options::mode(Encryption::Off));
        let probe = Probe::new();
        let transport = server.transport(probe.clone(), Encryption::Optional);
        let send = |tool: &str| {
            let request = call(&server.url(), tool, false);
            if !stream {
                return transport.round_trip(request).expect("answer").status;
            }
            match transport.open_stream(request).expect("answer") {
                OpenStreamResult::Response(response) => response.status,
                OpenStreamResult::Stream(_) => panic!("a stream"),
            }
        };
        let openings = || probe.sent().iter().filter(|r| is_open(&r.body)).count();
        assert_eq!(send("svc.echo"), 200);
        // Another refusal leaves the verdict alone.
        assert_eq!(send("jack.no.such"), 403);
        assert_eq!(openings(), 1, "stream {stream}");

        server.restart(Options::mode(Encryption::Required));
        let sent = probe.sent().len();
        assert_eq!(send("svc.echo"), 403);
        assert_eq!(probe.sent().len(), sent + 1, "not resent");
        assert_eq!(send("svc.echo"), 200);
        assert_eq!(openings(), 2, "stream {stream}");
        assert!(is_envelope(&probe.sent().last().unwrap().body));
    }
}

fn enrollment() -> serde_json::Value {
    json!({
        "invite_key": encode_b64url(&[1; 32]),
        "invite_proof": encode_b64url(&[2; 64]),
        "name": "newbie",
        "public_key": encode_b64url(&[3; 32]),
    })
}

#[test]
fn only_a_well_formed_enrollment_goes_out_in_the_clear() {
    let server = Server::start(Options::mode(Encryption::Required));
    for era in [ClientEra::Legacy, ClientEra::Modern] {
        for extra in [false, true] {
            let probe = Probe::new();
            let client = server.client(&server.url(), probe.clone(), Encryption::Required, era);
            let mut arguments = enrollment();
            if extra {
                arguments["note"] = "ARGUMENT-MARKER".into();
            }
            // A registered key cannot enroll: only the way the call went matters.
            let _ = client.call_tool_raw("jack.enroll", Some(&arguments));
            let last = probe.sent().pop().expect("sent");
            assert_eq!(is_envelope(&last.body), extra, "{era:?}");
            assert!(!String::from_utf8_lossy(&last.body).contains("ARGUMENT-MARKER"));
        }
    }
}

#[test]
fn exempt_calls_never_carry_the_mcp_session() {
    let server = Server::start(Options::mode(Encryption::Required));
    for tool in ["jack.enroll", "jack.session.open"] {
        let probe = Probe::new();
        let transport = server.transport(probe.clone(), Encryption::Required);
        let mut request = call(&server.url(), tool, false);
        let arguments = if tool == "jack.enroll" {
            enrollment()
        } else {
            json!({"suite": "enc1", "public_key": encode_b64url(&[3; 32])})
        };
        request.body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}})
        .to_string()
        .into_bytes();
        let header = ("Mcp-Session-Id".to_owned(), "SESSION-MARKER".to_owned());
        request.headers.push(header);
        let _ = transport.round_trip(request);
        let sent = probe.sent();
        assert_eq!(sent.len(), 1, "{tool}");
        assert!(sent[0].header("Mcp-Session-Id").is_none(), "{tool}");
    }
}
