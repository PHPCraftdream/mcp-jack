//! The exemption of an enrollment and the erasure of ended sessions.

use std::sync::Arc;

use serde_json::{json, Value};

use super::exempt::{is_exempt, with_own_headers};
use super::session::Session;
use super::{ClientEncryption, Encryption};
use crate::client::transport::HttpRequest;
use crate::encoding::encode_b64url;
use crate::encryption::keys::{Secret, SessionKeys};

fn request(params: Value, modern: bool) -> HttpRequest {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params});
    let mut headers = vec![("Mcp-Session-Id".to_owned(), "secret".to_owned())];
    if modern {
        headers.push(("Mcp-Method".to_owned(), "tools/call".to_owned()));
    }
    HttpRequest {
        method: "POST".to_owned(),
        url: "https://enc.test/mcp".to_owned(),
        headers,
        body: body.to_string().into_bytes(),
    }
}

fn arguments() -> Value {
    json!({
        "invite_key": encode_b64url(&[1; 32]),
        "invite_proof": encode_b64url(&[2; 64]),
        "name": "newbie",
        "public_key": encode_b64url(&[3; 32]),
    })
}

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

fn enroll(arguments: Value) -> Value {
    json!({"name": "jack.enroll", "arguments": arguments})
}

#[test]
fn only_a_well_formed_enrollment_is_exempt() {
    let mut modern = enroll(arguments());
    modern["_meta"] = meta();
    assert!(is_exempt(&request(enroll(arguments()), false)));
    assert!(is_exempt(&request(modern.clone(), true)));
    // The headers do not decide: both forms are free of other content.
    assert!(is_exempt(&request(modern.clone(), false)));
    assert!(is_exempt(&request(enroll(arguments()), true)));
    for (member, value) in [
        ("id", json!("content")),
        ("id", json!(-1)),
        ("id", json!(1.5)),
        ("note", json!("content")),
    ] {
        let mut changed = request(enroll(arguments()), false);
        let mut body: Value = serde_json::from_slice(&changed.body).unwrap();
        body[member] = value;
        changed.body = body.to_string().into_bytes();
        assert!(!is_exempt(&changed), "{member}");
    }
    for (member, value) in [
        (
            "io.modelcontextprotocol/clientInfo",
            json!({"name": "content"}),
        ),
        ("progressToken", json!("content")),
        (
            "io.modelcontextprotocol/protocolVersion",
            json!("not a name"),
        ),
        (
            "io.modelcontextprotocol/clientCapabilities",
            json!({"x": "content"}),
        ),
    ] {
        let mut wrong = modern.clone();
        wrong["_meta"][member] = value;
        assert!(!is_exempt(&request(wrong, true)), "{member}");
    }

    let changed = [
        ("extra", json!("content")),
        ("invite_key", json!(encode_b64url(&[1; 31]))),
        ("invite_key", json!(format!("{}=", encode_b64url(&[1; 32])))),
        ("invite_proof", json!(encode_b64url(&[2; 63]))),
        ("public_key", json!(7)),
        ("name", json!("not a name")),
    ];
    for (member, value) in changed {
        let mut wrong = arguments();
        wrong[member] = value;
        assert!(!is_exempt(&request(enroll(wrong), false)), "{member}");
    }
    let mut missing = arguments();
    missing.as_object_mut().unwrap().remove("name");
    assert!(!is_exempt(&request(enroll(missing), false)));
    let mut params = enroll(arguments());
    params["note"] = json!("content");
    assert!(!is_exempt(&request(params, false)));
}

#[test]
fn only_a_well_formed_opening_is_exempt() {
    let open = |arguments: Value| {
        is_exempt(&request(
            json!({"name": "jack.session.open", "arguments": arguments}),
            false,
        ))
    };
    let key = encode_b64url(&[3; 32]);
    assert!(open(json!({"suite": "enc1", "public_key": key})));
    assert!(!open(
        json!({"suite": "enc1", "public_key": key, "note": "x"})
    ));
    assert!(!open(json!({"suite": "enc1", "public_key": "content"})));
    assert!(!open(json!({"suite": "content", "public_key": key})));
}

#[test]
fn an_exempt_call_drops_the_mcp_session() {
    let mut request = request(enroll(arguments()), true);
    for (name, value) in [
        ("Mcp-Param-Text", "content"),
        ("mcp-name", "content"),
        ("MCP-Protocol-Version", "content"),
        ("X-Other", "kept"),
    ] {
        request.headers.push((name.to_owned(), value.to_owned()));
    }
    let cleaned = with_own_headers(request);
    assert_eq!(cleaned.headers.len(), 2);
    assert!(cleaned.header("X-Other").is_some());
    assert!(cleaned.header("Mcp-Session-Id").is_none());
    assert!(cleaned.header("Mcp-Method").is_some());
}

#[test]
fn any_request_erases_the_keys_of_ended_sessions() {
    let client = ClientEncryption::new(Encryption::Optional);
    let slot = client.slot("kid", "https://enc.test/mcp");
    let session = Arc::new(Session {
        sid: [0; 16],
        keys: Arc::new(SessionKeys {
            c2s: Secret::new([1; 32]),
            s2c: Secret::new([2; 32]),
        }),
        good_until: 100,
    });
    slot.state.lock().unwrap().session = Some(Arc::clone(&session));
    let mut get = request(json!({}), false);
    get.method = "GET".to_owned();
    client.plan(&get, 99).expect("plain");
    assert_eq!(Arc::strong_count(&session), 2, "still live");
    client.plan(&get, 100).expect("plain");
    assert_eq!(Arc::strong_count(&session), 1, "erased");
}
