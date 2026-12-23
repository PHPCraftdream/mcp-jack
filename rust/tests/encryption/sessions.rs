//! Spec section 9 items 4 and 5 and the session life of the client: no silent
//! downgrade, one resend, renewal, eviction, restart and concurrent opening.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::json;

use mcp_jack::auth_header::{format_response_auth, parse_request_auth, ResponseAuth};
use mcp_jack::client::transport::{HttpRequest, HttpResponse, Transport, TransportError};
use mcp_jack::client::ClientEra;
use mcp_jack::encoding::encode_b64url;
use mcp_jack::encryption::{Encryption, SessionLimits};
use mcp_jack::signing::response_signing_string;
use mcp_jack::user_key::ServerSigningKey;

use super::harness::*;

/// A refusal of `request` signed by `key`.
fn signed(request: &HttpRequest, key: &ServerSigningKey, status: u16, code: &str) -> HttpResponse {
    let body = json!({"error": {"code": code, "message": "m"}})
        .to_string()
        .into_bytes();
    signed_body(request, key, status, body)
}

fn signed_body(
    request: &HttpRequest,
    key: &ServerSigningKey,
    status: u16,
    body: Vec<u8>,
) -> HttpResponse {
    let auth = parse_request_auth(&[request.header("Jack-Auth").unwrap()]).unwrap();
    let message = response_signing_string(i64::from(status), &auth.sig, key.kid(), auth.ts, &body);
    let header = format_response_auth(&ResponseAuth {
        kid: key.kid().to_owned(),
        ts: auth.ts,
        sig: encode_b64url(&key.sign(message.as_bytes())),
    });
    HttpResponse::new(status, vec![("Jack-Auth".to_owned(), header)], body)
}

#[test]
fn only_a_verified_refusal_allows_a_plain_request() {
    type Answer = fn(&HttpRequest) -> Result<HttpResponse, TransportError>;
    let unsigned: Answer = |_| {
        let body = br#"{"error":{"code":"operation_denied","message":"m"}}"#.to_vec();
        Ok(HttpResponse::new(403, Vec::new(), body))
    };
    let dropped: Answer = |_| Err(TransportError::Transport("connection dropped".to_owned()));
    let wrong_key: Answer = |request| {
        let other = ServerSigningKey::from_bytes(&[5; 32]);
        Ok(signed(request, &other, 403, "operation_denied"))
    };
    let other_refusal: Answer = |request| {
        Ok(signed(
            request,
            &server_key(),
            429,
            "session_limit_exceeded",
        ))
    };
    let server = Server::start(Options::mode(Encryption::Optional));
    for mode in [Encryption::Optional, Encryption::Required] {
        for answer in [unsigned, dropped, wrong_key, other_refusal] {
            let probe = Probe::new().faking(move |request| Some(answer(request)));
            let transport = server.transport(probe.clone(), mode);
            let request = call(&server.url(), "svc.echo", false);
            assert!(transport.round_trip(request.clone()).is_err());
            assert!(transport.round_trip(request).is_err());
            assert!(probe.sent().iter().all(|r| is_open(&r.body)), "{mode:?}");
        }
    }
    assert_eq!(server.arrived(), 0);
}

#[test]
fn an_optional_client_never_returns_to_plain_requests() {
    let server = Server::start(Options::mode(Encryption::Optional));
    let probe = Probe::new();
    let transport = server.transport(probe.clone(), Encryption::Optional);
    let request = call(&server.url(), "svc.echo", false);
    transport.round_trip(request.clone()).expect("encrypted");

    // The server comes back with encryption off and says so, signed.
    server.restart(Options::mode(Encryption::Off));
    server.time.advance(3600);
    let error = transport.round_trip(request.clone()).unwrap_err();
    assert_eq!(transport_code(&error), "encryption_unavailable");
    let mut get = request;
    get.method = "GET".to_owned();
    get.body.clear();
    let sent = probe.sent().len();
    assert_method_refusal(&transport.round_trip(get).expect("local answer"));
    assert_eq!(probe.sent().len(), sent, "nothing was sent");
    assert!(probe
        .sent()
        .iter()
        .all(|r| is_open(&r.body) || is_envelope(&r.body)));
    assert_eq!(server.handled().len(), 1);
}

#[test]
fn not_supported_is_remembered_for_an_hour() {
    let server = Server::start(Options::mode(Encryption::Off));
    let probe = Probe::new();
    let transport = server.transport(probe.clone(), Encryption::Optional);
    let openings = || probe.sent().iter().filter(|r| is_open(&r.body)).count();
    for _ in 0..2 {
        let response = transport.round_trip(call(&server.url(), "svc.echo", false));
        assert_eq!(response.expect("plain").status, 200);
    }
    assert_eq!(openings(), 1);
    server.time.advance(3601);
    transport
        .round_trip(call(&server.url(), "svc.echo", false))
        .expect("plain");
    assert_eq!(openings(), 2);
}

#[test]
fn a_restart_costs_one_resend_and_one_execution() {
    let server = Server::start(Options::mode(Encryption::Required));
    let probe = Probe::new();
    let client = server.client(
        &server.url(),
        probe.clone(),
        Encryption::Required,
        ClientEra::Legacy,
    );
    client.call_tool_raw("svc.echo", None).expect("first");
    server.restart(Options::mode(Encryption::Required));
    client
        .call_tool_raw("svc.echo", None)
        .expect("after restart");
    assert_eq!(server.handled().len(), 2);
    let kinds: Vec<bool> = probe.sent().iter().map(|r| is_envelope(&r.body)).collect();
    // open, envelope; refused envelope, open, resent envelope.
    assert_eq!(kinds, [false, true, true, false, true]);
    let sent = probe.sent();
    assert_ne!(sent[2].body[20..36], sent[4].body[20..36], "a fresh mid");
}

#[test]
fn a_second_unknown_session_is_not_resent() {
    let server = Server::start(Options::mode(Encryption::Required));
    let probe = Probe::new().faking(|request| {
        is_envelope(&request.body).then(|| {
            Ok(signed(
                request,
                &server_key(),
                409,
                "encryption_session_unknown",
            ))
        })
    });
    let transport = server.transport(probe.clone(), Encryption::Required);
    let response = transport
        .round_trip(call(&server.url(), "svc.echo", false))
        .expect("the refusal is the answer");
    assert_eq!(response.status, 409);
    let envelopes = probe.sent().iter().filter(|r| is_envelope(&r.body)).count();
    assert_eq!(envelopes, 2);
}

#[test]
fn a_session_is_renewed_before_it_ends() {
    let limits = SessionLimits::new(600, 8, 4096).unwrap();
    let mut options = Options::mode(Encryption::Required);
    options.limits = limits;
    let server = Server::start(options);
    let probe = Probe::new();
    let transport = server.transport(probe.clone(), Encryption::Required);
    let send = || {
        let response = transport.round_trip(call(&server.url(), "svc.echo", false));
        assert_eq!(response.expect("call").status, 200);
    };
    send();
    server.time.advance(500);
    send();
    server.time.advance(80);
    send();
    let openings = probe.sent().iter().filter(|r| is_open(&r.body)).count();
    assert_eq!(openings, 2);
    // Renewed ahead of expiry, so the server never refused.
    assert_eq!(probe.sent().len(), 5);
}

#[test]
fn an_evicted_session_is_reopened() {
    let mut options = Options::mode(Encryption::Required);
    options.limits = SessionLimits::new(3600, 1, 8).unwrap();
    let server = Server::start(options);
    let first = server.transport(Probe::new(), Encryption::Required);
    let second = server.transport(Probe::new(), Encryption::Required);
    for transport in [&first, &second, &first, &second] {
        let response = transport.round_trip(call(&server.url(), "svc.echo", false));
        assert_eq!(response.expect("call").status, 200);
    }
    assert_eq!(server.handled().len(), 4);
}

#[test]
fn concurrent_first_requests_share_one_opening() {
    let server = Server::start(Options::mode(Encryption::Required));
    let probe = Probe::new();
    let transport = server.transport(probe.clone(), Encryption::Required);
    let url = server.url();
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| {
                let response = transport.round_trip(call(&url, "svc.echo", false));
                assert_eq!(response.expect("call").status, 200);
            });
        }
    });
    let openings = probe.sent().iter().filter(|r| is_open(&r.body)).count();
    assert_eq!(openings, 1);
}

#[test]
fn a_failed_opening_does_not_poison_the_client() {
    let server = Server::start(Options::mode(Encryption::Required));
    let failed = Arc::new(AtomicBool::new(false));
    let once = Arc::clone(&failed);
    let probe = Probe::new().faking(move |_| {
        (!once.swap(true, Ordering::SeqCst))
            .then(|| Err(TransportError::Transport("cut".to_owned())))
    });
    let transport = server.transport(probe, Encryption::Required);
    assert!(transport
        .round_trip(call(&server.url(), "svc.echo", false))
        .is_err());
    let response = transport.round_trip(call(&server.url(), "svc.echo", false));
    assert_eq!(response.expect("second").status, 200);
}

#[test]
fn an_unusable_opening_answer_is_a_bad_response() {
    let server = Server::start(Options::mode(Encryption::Required));
    let sid = encode_b64url(&[1; 16]);
    let result = |public: [u8; 32], expires_in: i64| {
        json!({"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {
            "suite": "enc1", "sid": sid, "public_key": encode_b64url(&public),
            "expires_in": expires_in,
        }}})
        .to_string()
    };
    for answer in [
        "not json".to_owned(),
        result([0; 32], 60),
        result([9; 32], 0),
        result([9; 32], 3601),
    ] {
        let probe = Probe::new().faking(move |request| {
            let body = answer.clone().into_bytes();
            Some(Ok(signed_body(request, &server_key(), 200, body)))
        });
        let transport = server.transport(probe.clone(), Encryption::Required);
        let error = transport
            .round_trip(call(&server.url(), "svc.echo", false))
            .unwrap_err();
        assert_eq!(transport_code(&error), "encryption_bad_response");
        assert_eq!(probe.sent().len(), 1);
    }
}

#[test]
fn the_opening_keeps_proxy_headers_and_never_the_mcp_session() {
    let server = Server::start(Options::mode(Encryption::Required));
    for modern in [false, true] {
        let probe = Probe::new();
        let transport = server.transport(probe.clone(), Encryption::Required);
        let mut request = call(&server.url(), "svc.echo", modern);
        for (name, value) in [
            ("Authorization", "Bearer PROXY-TOKEN"),
            ("Mcp-Session-Id", "MCP-SESSION-MARKER"),
            ("Mcp-Param-Note", "PARAM-MARKER"),
            ("Jack-Accept", "s1"),
            ("Content-Language", "xx"),
        ] {
            request.headers.push((name.to_owned(), value.to_owned()));
        }
        if !modern {
            let version = ("MCP-Protocol-Version".to_owned(), "2025-11-25".to_owned());
            request.headers.push(version);
        }
        let response = transport.round_trip(request).expect("call");
        assert_eq!(response.status, 200, "modern {modern}");
        let sent = probe.sent();
        let opening = &sent[0];
        assert!(is_open(&opening.body));
        // Everything the transport was given for the opening, headers and body.
        let bytes = format!(
            "{:?}{}",
            opening.headers,
            String::from_utf8_lossy(&opening.body)
        );
        for marker in ["MCP-SESSION-MARKER", "PARAM-MARKER", "svc.echo"] {
            assert!(!bytes.contains(marker), "{marker}, modern {modern}");
        }
        assert_eq!(opening.header("Authorization"), Some("Bearer PROXY-TOKEN"));
        assert!(opening.header("Jack-Accept").is_none());
        assert!(opening.header("Content-Language").is_none());
        assert_eq!(opening.header_values("Content-Type"), ["application/json"]);
        let version = if modern { "2026-07-28" } else { "2025-11-25" };
        assert_eq!(opening.header_values("MCP-Protocol-Version"), [version]);
    }
}

#[test]
fn headers_that_cannot_be_encrypted_go_plain_only_without_support() {
    let repeated = |url: &str| {
        let mut request = call(url, "svc.echo", false);
        for _ in 0..2 {
            let header = ("Mcp-Param-Note".to_owned(), "x".to_owned());
            request.headers.push(header);
        }
        request
    };
    for mode in [Encryption::Off, Encryption::Optional] {
        let server = Server::start(Options::mode(mode));
        let probe = Probe::new();
        let transport = server.transport(probe.clone(), Encryption::Optional);
        let outcome = transport.round_trip(repeated(&server.url()));
        if mode == Encryption::Off {
            assert_eq!(outcome.expect("plain").status, 200);
        } else {
            assert_eq!(transport_code(&outcome.unwrap_err()), "encryption_required");
            assert!(probe.sent().iter().all(|r| is_open(&r.body)));
            assert!(server.handled().is_empty());
        }
    }
}

#[test]
fn signed_refusals_of_the_nonce_step_reach_the_caller() {
    let server = Server::start(Options::mode(Encryption::Required));
    for (code, accepted) in [
        ("durability_unavailable", true),
        ("state_changed", true),
        ("capacity_exhausted", true),
        ("clock_unsafe", true),
        ("some_other_failure", false),
    ] {
        let probe = Probe::new().faking(move |request| {
            is_envelope(&request.body).then(|| Ok(signed(request, &server_key(), 503, code)))
        });
        let transport = server.transport(probe.clone(), Encryption::Required);
        let outcome = transport.round_trip(call(&server.url(), "svc.echo", false));
        if accepted {
            let response = outcome.expect(code);
            assert_eq!(response.status, 503);
            assert!(String::from_utf8_lossy(&response.body).contains(code));
        } else {
            let error = outcome.unwrap_err();
            assert_eq!(transport_code(&error), "encryption_plaintext_response");
        }
        // Never resent.
        assert_eq!(probe.sent().len(), 2, "{code}");
    }
}
