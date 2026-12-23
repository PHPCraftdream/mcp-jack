//! Spec section 9 items 2 and 6: every pair of modes in both eras, the answer
//! kinds, header protection and the capture.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::json;

use mcp_jack::client::signer::Signer;
use mcp_jack::client::transport::{OpenStreamResult, Transport};
use mcp_jack::client::{ClientEra, ClientError, EncryptingTransport};
use mcp_jack::encryption::Encryption;

use super::harness::*;

const MODES: [Encryption; 3] = [Encryption::Off, Encryption::Optional, Encryption::Required];

#[test]
fn every_pair_of_modes_in_both_eras() {
    for server_mode in MODES {
        let server = Server::start(Options::mode(server_mode));
        for client_mode in MODES {
            for era in [ClientEra::Legacy, ClientEra::Modern] {
                let case = format!("client {client_mode:?} server {server_mode:?} {era:?}");
                let probe = Probe::new();
                let client = server.client(&server.url(), probe.clone(), client_mode, era);
                let before = server.handled().len();
                let echoed = client.call_tool_raw("svc.echo", Some(&json!({"n": 1})));
                let native = client.call_tool_raw("jack.whoami", None);
                let envelopes = probe.sent().iter().filter(|r| is_envelope(&r.body)).count();
                match (client_mode, server_mode) {
                    (Encryption::Off, Encryption::Required) => {
                        for outcome in [echoed, native] {
                            assert_eq!(
                                code(&outcome.unwrap_err()),
                                "encryption_required",
                                "{case}"
                            );
                        }
                        assert_eq!(server.handled().len(), before, "{case}");
                    }
                    (Encryption::Required, Encryption::Off) => {
                        for outcome in [echoed, native] {
                            let error = outcome.unwrap_err();
                            assert_eq!(code(&error), "encryption_unavailable", "{case}");
                        }
                        // Only openings left the client.
                        assert!(probe.sent().iter().all(|r| is_open(&r.body)), "{case}");
                        assert_eq!(server.handled().len(), before, "{case}");
                    }
                    _ => {
                        assert_eq!(echoed.expect(&case), json!({"echo": {"n": 1}}), "{case}");
                        assert_eq!(native.expect(&case)["name"], "alice", "{case}");
                        let encrypted =
                            client_mode != Encryption::Off && server_mode != Encryption::Off;
                        assert_eq!(envelopes, if encrypted { 2 } else { 0 }, "{case}");
                        let handled = server.handled();
                        assert_eq!(handled.len(), before + 1, "{case}");
                        assert_eq!(handled[before].encrypted, encrypted, "{case}");
                    }
                }
            }
        }
    }
}

#[test]
fn notification_error_answers_and_protected_headers() {
    let server = Server::start(Options::mode(Encryption::Required));
    // Outer MCP headers added on the way are unsigned and must be ignored.
    let probe = Probe::new().editing(|request| {
        if is_envelope(&request.body) {
            request
                .headers
                .push(("Mcp-Name".to_owned(), "svc.other".to_owned()));
            request
                .headers
                .push(("Mcp-Session-Id".to_owned(), "injected".to_owned()));
        }
    });
    let transport = server.transport(probe.clone(), Encryption::Required);

    let mut notify = call(&server.url(), "svc.echo", false);
    notify.body = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_vec();
    let response = transport.round_trip(notify).expect("notification");
    assert_eq!((response.status, response.body.len()), (202, 0));

    let response = transport
        .round_trip(call(&server.url(), "svc.echo", true))
        .expect("modern call");
    assert_eq!(response.status, 200);
    assert_eq!(response.header_values("Content-Type"), ["application/json"]);
    assert_eq!(
        response.header("Mcp-Session-Id"),
        Some("RESPONSE-SESSION-MARKER")
    );
    let handled = server.handled().pop().expect("handled");
    assert_eq!(handled.headers["Mcp-Name"], "svc.echo");
    assert_eq!(handled.headers["Content-Type"], "application/json");
    assert!(!handled.headers.contains_key("Mcp-Session-Id"));
    let envelope = probe.sent().pop().expect("sent");
    assert!(envelope.header("Mcp-Name").is_none() && envelope.header("Mcp-Method").is_none());

    let failed = transport
        .round_trip(call(&server.url(), "svc.fail", false))
        .expect("error answer");
    assert_eq!(failed.status, 500);
    assert!(String::from_utf8_lossy(&failed.body).contains("svc_broke"));

    let denied = transport
        .round_trip(call(&server.url(), "jack.no.such", false))
        .expect("native refusal");
    assert_eq!(denied.status, 403);
    assert!(String::from_utf8_lossy(&denied.body).contains("operation_denied"));

    // An era refusal of spec 04 comes back through the session too.
    let mut mismatch = call(&server.url(), "svc.echo", true);
    mismatch.headers.retain(|(name, _)| name != "Mcp-Name");
    mismatch
        .headers
        .push(("Mcp-Name".to_owned(), "svc.other".to_owned()));
    let refused = transport.round_trip(mismatch).expect("modern refusal");
    assert_eq!(refused.status, 400);
    assert!(String::from_utf8_lossy(&refused.body).contains("-32020"));
}

#[test]
fn nothing_readable_crosses_the_wire() {
    for mode in [Encryption::Off, Encryption::Required] {
        let server = Server::start(Options::mode(mode));
        let capture = Capture::to(server.address());
        let transport = server.transport(Probe::new(), mode);
        let response = transport
            .round_trip(call(&capture.url(), "svc.echo", true))
            .expect("call");
        assert!(String::from_utf8_lossy(&response.body).contains("ARGUMENT-MARKER"));
        for marker in &MARKERS[..3] {
            // The plain run proves the capture sees what it looks for.
            assert_eq!(
                capture.contains(marker),
                mode == Encryption::Off,
                "{marker}"
            );
        }
    }
}

#[test]
fn a_required_client_signs_and_sends_nothing_it_cannot_encrypt() {
    let server = Server::start(Options::mode(Encryption::Required));
    let probe = Probe::new();
    let signatures = Arc::new(AtomicUsize::new(0));
    let mut signing = server.signing(probe.clone());
    signing.signer = Arc::new(Counting(signer(), Arc::clone(&signatures)));
    let transport = EncryptingTransport::new(signing, Encryption::Required);
    let mut get = call(&server.url(), "svc.echo", false);
    get.method = "GET".to_owned();
    get.body.clear();
    assert_method_refusal(&transport.round_trip(get.clone()).expect("local answer"));
    let OpenStreamResult::Response(refused) = transport.open_stream(get).expect("local answer")
    else {
        panic!("a stream");
    };
    assert_method_refusal(&refused);
    let mut repeated = call(&server.url(), "svc.echo", false);
    for _ in 0..2 {
        repeated
            .headers
            .push(("Mcp-Name".to_owned(), "x".to_owned()));
    }
    let error = transport.round_trip(repeated).unwrap_err();
    assert_eq!(transport_code(&error), "encryption_required");
    assert!(probe.sent().is_empty());
    assert_eq!(server.arrived(), 0);
    assert_eq!(signatures.load(Ordering::SeqCst), 0);
}

/// A signer that counts what it was asked to sign.
struct Counting(Arc<dyn Signer>, Arc<AtomicUsize>);

impl Signer for Counting {
    fn kid(&self) -> &str {
        self.0.kid()
    }

    fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.sign(message)
    }
}

#[test]
fn the_exempt_calls_go_out_in_the_clear() {
    let server = Server::start(Options::mode(Encryption::Required));
    let probe = Probe::new();
    let client = server.client(
        &server.url(),
        probe.clone(),
        Encryption::Required,
        ClientEra::Legacy,
    );
    // A registered key cannot enroll again, but the server must get the call
    // itself rather than refuse it as unencrypted.
    let outcome = client.call_tool_raw(
        "jack.enroll",
        Some(&json!({
            "invite_key": mcp_jack::encoding::encode_b64url(&[1; 32]),
            "invite_proof": mcp_jack::encoding::encode_b64url(&[2; 64]),
            "name": "n",
            "public_key": mcp_jack::encoding::encode_b64url(&[3; 32]),
        })),
    );
    assert!(matches!(&outcome, Err(ClientError::Http(e)) if e.code != "encryption_required"));
    assert_eq!(probe.sent().len(), 1);
    assert!(!is_envelope(&probe.sent()[0].body));
}
