//! `Client::call`: any method over the three eras.

use super::*;

/// A `200` answer with the given `result` member.
fn result(id: i64, result: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#)
}

/// A legacy server: refuses the probe, accepts the handshake, answers the rest.
fn legacy_server(status: u16, reply: &'static str) -> Arc<StubTransport> {
    StubTransport::new(Box::new(move |req, _auth| {
        let id = req.id().unwrap_or(0);
        match req.method().as_str() {
            "server/discover" => (405, String::new(), vec![]),
            "initialize" => (200, initialize_result(id, LEGACY_VERSION), session_header()),
            "notifications/initialized" => (202, String::new(), vec![]),
            _ => (status, result(id, reply), vec![]),
        }
    }))
}

#[test]
fn legacy_sends_one_plain_request_and_returns_the_result() {
    let stub = StubTransport::new(Box::new(|req, _auth| {
        let id = req.id().unwrap_or(0);
        (
            200,
            result(id, r#"{"resources":[],"isError":true}"#),
            vec![],
        )
    }));
    let client = mk_client(Arc::clone(&stub), ClientEra::Legacy);

    let out = client
        .call("resources/list", None)
        .expect("verified result");

    assert_eq!(out, json!({"resources": [], "isError": true}));
    let seen = stub.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].body,
        r#"{"jsonrpc":"2.0","id":1,"method":"resources/list","params":{}}"#
    );
    assert_eq!(seen[0].header("MCP-Protocol-Version"), None);
    assert_eq!(seen[0].header("Mcp-Method"), None);
}

#[test]
fn modern_mirrors_the_method_and_name_source() {
    let stub = StubTransport::new(Box::new(|req, _auth| {
        let id = req.id().unwrap_or(0);
        (200, result(id, r#"{"contents":[]}"#), vec![])
    }));
    let client = mk_client(Arc::clone(&stub), ClientEra::Modern);

    let out = client
        .call("resources/read", Some(&json!({"uri": "file://x"})))
        .expect("verified result");

    assert_eq!(out, json!({"contents": []}));
    let seen = stub.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].header("Mcp-Method"), Some("resources/read"));
    assert_eq!(seen[0].header("Mcp-Name"), Some("file://x"));
    assert_eq!(
        seen[0].header("MCP-Protocol-Version"),
        Some(crate::modern::MODERN_MIN)
    );
    assert!(seen[0].params()["_meta"].is_object());
}

#[test]
fn modern_listing_drops_invalid_definitions() {
    let stub = StubTransport::new(Box::new(|req, _auth| {
        let id = req.id().unwrap_or(0);
        let listing = r#"{"tools":[{"name":"good","inputSchema":{"type":"object"}},{"name":"bad","inputSchema":{"type":"object","properties":{"a":{"type":"number","x-mcp-header":"A"}}}}],"nextCursor":"n"}"#;
        (200, result(id, listing), vec![])
    }));
    let client = mk_client(Arc::clone(&stub), ClientEra::Modern);

    let out = client.call("tools/list", None).expect("verified result");

    assert_eq!(
        out,
        json!({"tools": [{"name": "good", "inputSchema": {"type": "object"}}], "nextCursor": "n"})
    );
}

#[test]
fn modern_tools_call_resyncs_once_after_a_header_mismatch() {
    let calls = Mutex::new(0usize);
    let stub = StubTransport::new(Box::new(move |req, _auth| {
        let id = req.id().unwrap_or(0);
        if req.method() == "tools/list" {
            let listing = r#"{"tools":[{"name":"w","inputSchema":{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"}}}}]}"#;
            return (200, result(id, listing), vec![]);
        }
        let mut n = calls.lock().expect("counter");
        *n += 1;
        if *n == 1 {
            (400, rpc_error(id, -32020, "header mismatch"), vec![])
        } else {
            (200, result(id, r#"{"ok":true}"#), vec![])
        }
    }));
    let client = mk_client(Arc::clone(&stub), ClientEra::Modern);
    client.refresh_tool_catalog().expect("catalog");

    let params = json!({"name": "w", "arguments": {"region": "eu"}});
    let out = client.call("tools/call", Some(&params)).expect("retried");

    assert_eq!(out, json!({"ok": true}));
    assert_eq!(
        stub.methods(),
        ["tools/list", "tools/call", "tools/list", "tools/call"]
    );
    assert_eq!(stub.seen()[3].header("Mcp-Param-Region"), Some("eu"));
}

#[test]
fn auto_modern_probes_then_sends_the_method() {
    let stub = StubTransport::new(Box::new(|req, _auth| {
        let id = req.id().unwrap_or(0);
        match req.method().as_str() {
            "server/discover" => (200, discover_result(id), vec![]),
            _ => (200, result(id, r#"{"prompts":[]}"#), vec![]),
        }
    }));
    let client = mk_client(Arc::clone(&stub), ClientEra::Auto);

    let out = client.call("prompts/list", None).expect("verified result");

    assert_eq!(out, json!({"prompts": []}));
    assert_eq!(stub.methods(), ["server/discover", "prompts/list"]);
    assert_eq!(stub.seen()[1].header("Mcp-Method"), Some("prompts/list"));
}

#[test]
fn auto_legacy_carries_the_session() {
    let stub = legacy_server(200, r#"{"resources":[]}"#);
    let client = mk_client(Arc::clone(&stub), ClientEra::Auto);

    client
        .call("resources/list", None)
        .expect("verified result");

    let seen = stub.seen();
    assert_eq!(
        stub.methods(),
        [
            "server/discover",
            "initialize",
            "notifications/initialized",
            "resources/list"
        ]
    );
    assert_eq!(seen[3].header("Mcp-Session-Id"), Some(SESSION));
    assert_eq!(seen[3].header("MCP-Protocol-Version"), Some(LEGACY_VERSION));
    assert_eq!(seen[3].header("Mcp-Method"), None);
}

#[test]
fn a_session_404_rehandshakes_without_replaying() {
    let stub = legacy_server(404, "null");
    let client = mk_client(Arc::clone(&stub), ClientEra::Auto);

    let err = client
        .call("resources/list", None)
        .expect_err("the 404 is returned");

    assert!(matches!(err, ClientError::Http(_)), "{err}");
    assert_eq!(
        stub.methods(),
        [
            "server/discover",
            "initialize",
            "notifications/initialized",
            "resources/list",
            "initialize",
            "notifications/initialized"
        ]
    );
}

#[test]
fn a_version_refusal_falls_back_to_legacy() {
    let lists = Mutex::new(0usize);
    let stub = StubTransport::new(Box::new(move |req, _auth| {
        let id = req.id().unwrap_or(0);
        match req.method().as_str() {
            "server/discover" => (200, discover_result(id), vec![]),
            "initialize" => (200, initialize_result(id, LEGACY_VERSION), session_header()),
            "notifications/initialized" => (202, String::new(), vec![]),
            _ => {
                let mut n = lists.lock().expect("counter");
                *n += 1;
                if *n == 1 {
                    (400, version_mismatch(id, r#"["2025-11-25"]"#), vec![])
                } else {
                    (200, result(id, r#"{"resources":[]}"#), vec![])
                }
            }
        }
    }));
    let client = mk_client(Arc::clone(&stub), ClientEra::Auto);

    client.call("resources/list", None).expect("legacy result");

    assert_eq!(
        stub.methods(),
        [
            "server/discover",
            "resources/list",
            "initialize",
            "notifications/initialized",
            "resources/list"
        ]
    );
}

#[test]
fn rpc_errors_are_typed_in_every_era() {
    for era in [ClientEra::Legacy, ClientEra::Modern, ClientEra::Auto] {
        for status in [200, 400] {
            let stub = StubTransport::new(Box::new(move |req, _auth| {
                let id = req.id().unwrap_or(0);
                match req.method().as_str() {
                    "server/discover" => (200, discover_result(id), vec![]),
                    _ => (status, rpc_error(id, -32602, "bad params"), vec![]),
                }
            }));
            let client = mk_client(stub, era);

            let err = client.call("resources/list", None).expect_err("rpc error");

            assert!(
                matches!(&err, ClientError::Rpc(e) if e.code == -32602),
                "{era:?} {status}: {err}"
            );
        }
    }
}

/// Damages the signed reply of a [`StubTransport`].
struct Damaged {
    inner: Arc<StubTransport>,
    damage: fn(&mut HttpResponse),
}

impl Transport for Damaged {
    fn round_trip(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut resp = self.inner.round_trip(req)?;
        (self.damage)(&mut resp);
        Ok(resp)
    }
}

#[test]
fn unsigned_and_forged_replies_are_refused() {
    let unsigned: fn(&mut HttpResponse) = |resp| {
        resp.headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case("Jack-Auth"));
    };
    let forged: fn(&mut HttpResponse) = |resp| {
        resp.body = result(1, r#"{"resources":["forged"]}"#).into_bytes();
    };
    for era in [ClientEra::Legacy, ClientEra::Modern, ClientEra::Auto] {
        for damage in [unsigned, forged] {
            let inner = StubTransport::new(Box::new(|req, _auth| {
                let id = req.id().unwrap_or(0);
                (200, result(id, r#"{"resources":[]}"#), vec![])
            }));
            let client = crate::client::rpc::RpcClientBuilder::new(
                BASE_URL,
                AUD,
                alice(),
                svc_key(),
                Arc::new(Damaged { inner, damage }),
            )
            .clock(Arc::new(|| FIXED_TS))
            .try_build()
            .expect("valid config")
            .with_era(era);

            let err = client
                .call("resources/list", None)
                .expect_err("unverified reply");

            assert!(matches!(err, ClientError::Protocol(_)), "{era:?}: {err}");
        }
    }
}

#[test]
fn invalid_method_or_params_send_nothing() {
    let stub = StubTransport::new(Box::new(|_, _| panic!("nothing may be sent")));
    let client = mk_client(Arc::clone(&stub), ClientEra::Auto);

    for method in ["", "a\nb", "a\u{7f}"] {
        assert!(client.call(method, None).is_err(), "{method:?}");
    }
    for params in [json!(null), json!([1]), json!("x")] {
        assert!(client.call("ping", Some(&params)).is_err(), "{params}");
    }
    assert!(stub.seen().is_empty());
}
